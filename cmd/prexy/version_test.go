package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	mod := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	for _, c := range []struct {
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		{"1.2.3", mod("v9.9.9"), "1.2.3"}, // release build: -X main.version wins
		{"dev", mod("v1.2.3"), "1.2.3"},   // go install …@v1.2.3
		{"dev", mod("(devel)"), "dev"},    // go build without version control
		{"dev", mod(""), "dev"},
		{"dev", mod("v0.0.0-20261225100000-7bc21b1aaaaa+dirty"), "0.0.0-20261225100000-7bc21b1aaaaa+dirty"},
	} {
		if got := resolveVersion(c.linked, c.info); got != c.want {
			t.Errorf("resolveVersion(%q, %q) = %q, want %q", c.linked, c.info.Main.Version, got, c.want)
		}
	}
}

func TestBuildDetails(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: "go1.27.5", Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "7bc21b1aaaaabbbbccccddddeeeeffff00001111"},
		{Key: "vcs.time", Value: "2026-12-25T10:00:00Z"},
		{Key: "vcs.modified", Value: "true"},
	}}
	if got, want := buildDetails(info), " (commit 7bc21b1aaaaa, modified, committed 2026-12-25T10:00:00Z, go1.27.5)"; got != want {
		t.Errorf("buildDetails = %q, want %q", got, want)
	}
	// A build from a source archive, as Homebrew or a tarball gives, has no commit.
	if got, want := buildDetails(&debug.BuildInfo{GoVersion: "go1.27.5"}), " (go1.27.5)"; got != want {
		t.Errorf("buildDetails = %q, want %q", got, want)
	}
	if got := buildDetails(&debug.BuildInfo{}); got != "" {
		t.Errorf("buildDetails of empty info = %q, want nothing", got)
	}
}
