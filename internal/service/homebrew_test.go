package service

import (
	"os"
	"path/filepath"
	"testing"
)

// brewPrefix lays out a Homebrew prefix with prexy 1.0.0 installed: the keg
// in the Cellar, the opt link to it, and the link in bin.
func brewPrefix(t *testing.T) (prefix, keg string) {
	t.Helper()
	prefix, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var is a symlink
	if err != nil {
		t.Fatal(err)
	}
	keg = filepath.Join(prefix, "Cellar", "prexy", "1.0.0")
	for _, dir := range []string{filepath.Join(keg, "bin"), filepath.Join(prefix, "opt"), filepath.Join(prefix, "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(keg, "bin", "prexy"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Homebrew's links are relative, like these.
	if err := os.Symlink("../Cellar/prexy/1.0.0", filepath.Join(prefix, "opt", "prexy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Cellar/prexy/1.0.0/bin/prexy", filepath.Join(prefix, "bin", "prexy")); err != nil {
		t.Fatal(err)
	}
	return prefix, keg
}

func TestStableProgramUsesHomebrewOptPath(t *testing.T) {
	prefix, keg := brewPrefix(t)
	// What setup sees when run as <prefix>/bin/prexy.
	resolved, err := filepath.EvalSymlinks(filepath.Join(prefix, "bin", "prexy"))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(keg, "bin", "prexy"); resolved != want {
		t.Fatalf("resolved = %s, want %s", resolved, want)
	}
	stable := StableProgram(resolved)
	if want := filepath.Join(prefix, "opt", "prexy", "bin", "prexy"); stable != want {
		t.Fatalf("StableProgram(%s) = %s, want %s", resolved, stable, want)
	}

	// brew upgrade: a new keg, opt repointed, the old keg removed. The
	// recorded path must still lead to a prexy binary.
	newKeg := filepath.Join(prefix, "Cellar", "prexy", "1.1.0")
	if err := os.MkdirAll(filepath.Join(newKeg, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newKeg, "bin", "prexy"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	opt := filepath.Join(prefix, "opt", "prexy")
	if err := os.Remove(opt); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Cellar/prexy/1.1.0", opt); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(keg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(resolved); err == nil {
		t.Fatalf("%s survived the upgrade; the test proves nothing", resolved)
	}
	if got, err := filepath.EvalSymlinks(stable); err != nil || got != filepath.Join(newKeg, "bin", "prexy") {
		t.Fatalf("after upgrade %s resolves to %q, %v; want the new keg", stable, got, err)
	}
}

func TestStableProgramKeepsOtherPaths(t *testing.T) {
	prefix, _ := brewPrefix(t)
	plain := filepath.Join(prefix, "bin-elsewhere", "prexy")

	// A Cellar whose opt link points at another version: not the same file.
	other := filepath.Join(prefix, "Cellar", "prexy", "0.9.0", "bin", "prexy")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, nil, 0o755); err != nil {
		t.Fatal(err)
	}

	// A Cellar without an opt link.
	unlinked := filepath.Join(prefix, "Cellar", "other", "1.0.0", "bin", "prexy")

	for _, p := range []string{
		plain,
		"/usr/local/bin/prexy",
		other,
		unlinked,
		filepath.Join(prefix, "Cellar", "prexy"),
		filepath.Join(prefix, "Cellar", "prexy", "1.0.0"),
	} {
		if got := StableProgram(p); got != p {
			t.Errorf("StableProgram(%s) = %s, want it unchanged", p, got)
		}
	}
}
