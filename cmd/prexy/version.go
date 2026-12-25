package main

import (
	"runtime/debug"
	"strings"
)

// version is set by release builds with -ldflags "-X main.version=1.2.3".
// Other builds take it from the build information Go embeds, so
// `go install github.com/codetales/prexy/cmd/prexy@v1.2.3` reports 1.2.3 too.
var version = "dev"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		version = resolveVersion(version, info)
	}
}

// resolveVersion returns the version to report: the one set at link time,
// else the module version, else "dev".
func resolveVersion(linked string, info *debug.BuildInfo) string {
	if linked != "dev" && linked != "" {
		return linked
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return strings.TrimPrefix(v, "v")
	}
	return "dev"
}

// versionLine is what `prexy version` prints, such as
// "prexy 1.2.3 (commit 7bc21b1aaaaa, committed 2026-12-25T10:00:00Z, go1.27.5)".
// The commit and its time are present when the binary was built in a git
// checkout.
func versionLine() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "prexy " + version
	}
	return "prexy " + version + buildDetails(info)
}

func buildDetails(info *debug.BuildInfo) string {
	var commit, date, modified string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			commit = s.Value
		case "vcs.time":
			date = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				modified = ", modified"
			}
		}
	}
	var parts []string
	if commit != "" {
		if len(commit) > 12 {
			commit = commit[:12]
		}
		parts = append(parts, "commit "+commit+modified)
	}
	if date != "" {
		parts = append(parts, "committed "+date)
	}
	if info.GoVersion != "" {
		parts = append(parts, info.GoVersion)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
