package service

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestPlistIsWellFormed(t *testing.T) {
	a := Agent{Program: "/Users/me/bin/prexy", Config: "/Users/me/.config/prexy/config & more.toml", Path: "/opt/homebrew/bin:/usr/bin", Log: "/Users/me/Library/Logs/prexy.log"}
	p := a.Plist()
	d := xml.NewDecoder(strings.NewReader(string(p)))
	d.Strict = true
	d.Entity = xml.HTMLEntity
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("plist is not well-formed XML: %v\n%s", err, p)
		}
	}
	for _, want := range []string{"<string>run</string>", "config &amp; more.toml", "/opt/homebrew/bin:/usr/bin", "<key>SuccessfulExit</key>", Label} {
		if !strings.Contains(string(p), want) {
			t.Errorf("plist lacks %q", want)
		}
	}
	if got, err := configFromPlist(p); err != nil || got != a.Config {
		t.Errorf("configFromPlist = %q, %v; want %q", got, err, a.Config)
	}
	if _, err := configFromPlist([]byte("<plist><dict/></plist>")); err == nil {
		t.Error("configFromPlist accepted a plist without --config")
	}
}

func TestDescribe(t *testing.T) {
	running := "gui/501/local.prexy = {\n\tstate = running\n\tprogram = /x\n\tpid = 4242\n}"
	if got := describe(running); got != "running (pid 4242)" {
		t.Errorf("running: %q", got)
	}
	waiting := "gui/501/local.prexy = {\n\tstate = not running\n\tlast exit code = 2\n}"
	if got := describe(waiting); got != "not running, last exit code 2" {
		t.Errorf("waiting: %q", got)
	}
}
