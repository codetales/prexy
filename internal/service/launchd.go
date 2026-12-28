// Package service installs, starts and stops Prexy as a macOS LaunchAgent.
package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Label is the LaunchAgent's label.
const Label = "local.prexy"

// Agent describes the LaunchAgent Prexy installs.
type Agent struct {
	Program string // absolute path of the Prexy binary
	Config  string // absolute path of the configuration
	Path    string // PATH for Prexy and the commands it runs
	Log     string // file for Prexy's stdout and stderr
}

// Paths returns the LaunchAgent plist path and the default log path.
func Paths() (plist, log string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist"),
		filepath.Join(home, "Library", "Logs", "prexy.log"), nil
}

// Plist renders the LaunchAgent definition.
//
// RunAtLoad starts Prexy at login. KeepAlive restarts it only if it exits
// with an error, so `prexy stop` (which unloads it) is not undone.
func (a Agent) Plist() []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + esc(a.Program) + `</string>
		<string>run</string>
		<string>--config</string>
		<string>` + esc(a.Config) + `</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>` + esc(a.Path) + `</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>` + esc(a.Log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + esc(a.Log) + `</string>
</dict>
</plist>
`)
	return []byte(b.String())
}

// ErrNotMacOS is returned on systems without launchd.
var ErrNotMacOS = errors.New("service management uses launchd and works only on macOS; elsewhere run `prexy run` under your init system")

func domain() string { return "gui/" + strconv.Itoa(os.Getuid()) }
func target() string { return domain() + "/" + Label }

func launchctl(args ...string) (string, error) {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("launchctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Loaded reports whether the agent is loaded into launchd.
func Loaded() bool {
	_, err := launchctl("print", target())
	return err == nil
}

// Install writes the plist and (re)loads the agent, which starts Prexy.
func Install(a Agent) (plist string, err error) {
	if runtime.GOOS != "darwin" {
		return "", ErrNotMacOS
	}
	plist, _, err = Paths()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(a.Log), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(plist, a.Plist(), 0o644); err != nil {
		return "", err
	}
	if Loaded() {
		if _, err := launchctl("bootout", target()); err != nil {
			return "", err
		}
	}
	_, err = launchctl("bootstrap", domain(), plist)
	return plist, err
}

// Config returns the configuration path that `prexy setup` recorded in the
// LaunchAgent, which is the file the service reads when it starts.
func Config() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", ErrNotMacOS
	}
	plist, _, err := Paths()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(plist)
	if err != nil {
		return "", fmt.Errorf("Prexy is not set up as a service (%s missing): run `prexy setup` first", plist)
	}
	path, err := configFromPlist(data)
	if err != nil {
		return "", fmt.Errorf("%s: %v: run `prexy setup` again", plist, err)
	}
	return path, nil
}

// configFromPlist returns the argument after --config in a plist that
// Agent.Plist wrote.
func configFromPlist(data []byte) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Entity = xml.HTMLEntity
	var inString, next bool
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return "", errors.New("it has no --config argument")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inString = t.Name.Local == "string"
			text.Reset()
		case xml.CharData:
			if inString {
				text.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local != "string" {
				continue
			}
			inString = false
			if next {
				return text.String(), nil
			}
			next = text.String() == "--config"
		}
	}
}

// Start loads the installed agent, or restarts it if it is loaded.
func Start() error {
	if runtime.GOOS != "darwin" {
		return ErrNotMacOS
	}
	plist, _, err := Paths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(plist); err != nil {
		return fmt.Errorf("Prexy is not set up as a service (%s missing): run `prexy setup` first", plist)
	}
	if Loaded() {
		_, err = launchctl("kickstart", "-k", target())
		return err
	}
	_, err = launchctl("bootstrap", domain(), plist)
	return err
}

// Stop unloads the agent, which stops Prexy until `prexy start` or the next login.
func Stop() error {
	if runtime.GOOS != "darwin" {
		return ErrNotMacOS
	}
	if !Loaded() {
		return nil
	}
	_, err := launchctl("bootout", target())
	return err
}

// Status describes the agent's state, such as "running (pid 123)".
func Status() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", ErrNotMacOS
	}
	plist, _, err := Paths()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(plist); err != nil {
		return "not set up (run `prexy setup`)", nil
	}
	out, err := launchctl("print", target())
	if err != nil {
		return "stopped", nil
	}
	return describe(out), nil
}

var (
	stateRe = regexp.MustCompile(`(?m)^\s*state = (.+)$`)
	pidRe   = regexp.MustCompile(`(?m)^\s*pid = (\d+)$`)
	exitRe  = regexp.MustCompile(`(?m)^\s*last exit code = (.+)$`)
)

// describe summarizes `launchctl print` output.
func describe(out string) string {
	state := "loaded"
	if m := stateRe.FindStringSubmatch(out); m != nil {
		state = strings.TrimSpace(m[1])
	}
	if m := pidRe.FindStringSubmatch(out); m != nil {
		state += " (pid " + m[1] + ")"
	}
	if m := exitRe.FindStringSubmatch(out); m != nil && !strings.Contains(state, "pid") {
		state += ", last exit code " + strings.TrimSpace(m[1])
	}
	return state
}
