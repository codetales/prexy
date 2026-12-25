package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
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

// The socket is private from the moment it exists, whatever the process's
// file mode creation mask, which listen leaves as it found it.
func TestListenUnixSocketCreatedPrivate(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	path := filepath.Join(sockDir(t), "a.sock")
	ln, err := listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, _ := os.Lstat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v, want 0600", fi.Mode().Perm())
	}
	if mask := syscall.Umask(0); mask != 0 {
		t.Errorf("listen left the mask at %04o", mask)
	}
	// A file made afterwards has the mode the process's own mask gives it.
	other := filepath.Join(filepath.Dir(path), "file")
	if err := os.WriteFile(other, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(other); fi.Mode().Perm() != 0o666 {
		t.Errorf("a file made after listen has mode %v, want 0666", fi.Mode().Perm())
	}
}

func TestSharedDir(t *testing.T) {
	dir := sockDir(t)
	for mode, shared := range map[os.FileMode]bool{0o700: false, 0o755: false, 0o770: true, 0o777: true, 0o777 | os.ModeSticky: true} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if got := sharedDir(dir); (got != "") != shared {
			t.Errorf("mode %v: sharedDir = %q, want shared %v", mode, got, shared)
		}
	}
	if got := sharedDir(filepath.Join(dir, "missing")); got != "" {
		t.Errorf("a missing directory: %q", got)
	}
}

// A listener that fails while prexy runs ends Run with an error, after the
// usual shutdown, so that the process exits with an error and launchd, which
// restarts prexy only then, starts it again.
func TestServeReturnsListenerFailure(t *testing.T) {
	// serve is given the listener; the address in the configuration is not used.
	newProxy := func() (*Proxy, net.Listener) {
		cfg := &config.Config{Upstreams: []config.Upstream{{Name: "a", Listen: "127.0.0.1:7298", Endpoint: "http://127.0.0.1:1"}}}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test"), ln
	}
	p, ln := newProxy()
	done := make(chan error, 1)
	go func() { done <- p.serve(context.Background(), []net.Listener{ln}) }()
	ln.Close()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "listener failed") || !strings.Contains(err.Error(), `upstream "a"`) {
			t.Errorf("serve returned %v, want the listener's failure", err)
		}
	case <-time.After(stopTimeout + 5*time.Second):
		t.Fatal("serve did not return after its listener failed")
	}
	if p.life.enter() {
		t.Error("the proxy still takes requests after its listener failed")
	}

	// Stopping is not a failure.
	p, ln = newProxy()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- p.serve(ctx, []net.Listener{ln}) }()
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve returned %v after a stop, want nil", err)
	}
}
