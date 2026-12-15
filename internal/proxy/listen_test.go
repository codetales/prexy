package proxy

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sockDir(t *testing.T) string {
	d, err := os.MkdirTemp("", "pxs") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestListenUnixReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "new", "a.sock")
	ln, err := listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: the socket file stays, nothing listens.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if dir, _ := os.Stat(filepath.Dir(path)); dir.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v, want 0700", dir.Mode().Perm())
	}
	ln, err = listen("unix", path)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	defer ln.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v, want 0600", fi.Mode().Perm())
	}
	// A second prexy on the same path must refuse.
	if _, err := listen("unix", path); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second listen: %v, want 'already running'", err)
	}
}

func TestListenUnixRefusesNonSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "file")
	os.WriteFile(path, []byte("x"), 0o600)
	if _, err := listen("unix", path); err == nil {
		t.Fatal("replaced a regular file")
	}
}
