//go:build unix

package rex

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDialCommandEcho(t *testing.T) {
	c, err := DialCommand(context.Background(), []string{"cat"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read %q, %v", buf, err)
	}
}

func TestDialCommandFailureReportsStderr(t *testing.T) {
	c, err := DialCommand(context.Background(), []string{"sh", "-c", "echo nope >&2; exit 2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = io.ReadAll(c)
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("err = %v, want one carrying stderr", err)
	}
}

// A command that fails before reading its input reports why on a write too.
func TestDialCommandFailureOnWriteReportsStderr(t *testing.T) {
	c, err := DialCommand(context.Background(), []string{"sh", "-c", "echo nope >&2; exit 2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-c.(*cmdConn).exited
	_, err = c.Write([]byte("ping"))
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("err = %v, want one carrying stderr", err)
	}
}

func TestDialCommandMissingProgram(t *testing.T) {
	if _, err := DialCommand(context.Background(), []string{"prexy-no-such-program"}); err == nil {
		t.Fatal("no error")
	}
}

// Close ends the whole process group, including the command's children.
func TestDialCommandCloseKillsChildren(t *testing.T) {
	c, err := DialCommand(context.Background(), []string{"sh", "-c", "sleep 300 & echo $!; wait"})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, _ := c.Read(buf)
	pid := strings.TrimSpace(string(buf[:n]))
	c.Close()
	cc := c.(*cmdConn)
	select {
	case <-cc.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("command still running after Close")
	}
	if pid == "" {
		t.Fatal("no child pid")
	}
	// The child got SIGTERM with the group; give it a moment to go.
	deadline := time.Now().Add(3 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("child %s still alive", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Once the command has been waited for, its process ID may belong to
// another process, so Close signals nothing. While it runs, Close signals
// its group.
func TestDialCommandCloseAfterExitSignalsNothing(t *testing.T) {
	var signals atomic.Int32
	kill := killGroup
	killGroup = func(pgid int, sig syscall.Signal) {
		signals.Add(1)
		kill(pgid, sig)
	}
	defer func() { killGroup = kill }()

	c, err := DialCommand(context.Background(), []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	<-c.(*cmdConn).exited
	c.Close()
	if n := signals.Load(); n != 0 {
		t.Errorf("Close sent %d signals to a command that had been waited for", n)
	}

	c, err = DialCommand(context.Background(), []string{"sleep", "300"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-c.(*cmdConn).exited:
	case <-time.After(5 * time.Second):
		t.Fatal("command still running after Close")
	}
	if n := signals.Load(); n != 1 {
		t.Errorf("Close sent %d signals to a running command, want 1", n)
	}
}
