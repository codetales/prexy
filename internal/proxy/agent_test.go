package proxy_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/rex"
)

// testAgent runs an ssh-agent holding one fresh key with the given comment.
func testAgent(t *testing.T, comment string) string {
	t.Helper()
	for _, bin := range []string{"ssh-agent", "ssh-keygen", "ssh-add"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " not found")
		}
	}
	dir, _ := os.MkdirTemp("", "pxk")
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	agent := exec.Command("ssh-agent", "-D", "-a", sock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait() })
	key := filepath.Join(dir, "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		add := exec.Command("ssh-add", "-q", key)
		add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
		if add.Run() == nil {
			return sock
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-add failed")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// runPrexy runs Prexy for one upstream on a Unix socket and returns its path.
func runPrexy(t *testing.T, up config.Upstream, logs *logBuffer) string {
	t.Helper()
	dir, _ := os.MkdirTemp("", "pxp")
	t.Cleanup(func() { os.RemoveAll(dir) })
	up.Listen = filepath.Join(dir, "p.sock")
	cfg := &config.Config{Upstreams: []config.Upstream{up}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p := proxy.New(cfg, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), "test")
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		<-done
		if t.Failed() {
			t.Logf("Prexy log:\n%s", tail(logs.String(), 4000))
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if c, err := net.Dial("unix", up.Listen); err == nil {
			c.Close()
			return up.Listen
		}
		if time.Now().After(deadline) {
			t.Fatal("Prexy did not start")
		}
	}
}

// screenShows types cmd into a terminal and waits for want on its screen.
func screenShows(t *testing.T, c *rex.Client, sessionID, blockID, cmd, want string) bool {
	t.Helper()
	return strings.Contains(screenAfter(t, c, sessionID, blockID, cmd, want), want)
}

// screenAfter types cmd into a terminal and returns the screen once until
// appears on it, or after 20 seconds.
func screenAfter(t *testing.T, c *rex.Client, sessionID, blockID, cmd, until string) string {
	t.Helper()
	if _, err := c.Call(ctx(t), "com.superlogical.terminal.write", map[string]any{"session_id": sessionID, "block_id": blockID, "args": map[string]string{"data": cmd + "\r"}}); err != nil {
		t.Fatal(err)
	}
	var screen string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		res, err := c.Call(ctx(t), "com.superlogical.terminal.format", map[string]any{"session_id": sessionID, "block_id": blockID, "args": map[string]string{"format": "text"}})
		if err == nil {
			screen = string(res)
			if strings.Contains(screen, until) {
				break
			}
		}
	}
	return screen
}

func TestSSHAgentForwarding(t *testing.T) {
	if _, err := exec.LookPath("rex"); err != nil {
		t.Skip("rex CLI not on PATH")
	}
	agentSock := testAgent(t, "prexy-test-key")
	srv := startRex(t, "agent", "")
	host := agent(t, srv)
	before, _, blockBefore := newSession(t, host, "before")

	logs := &logBuffer{}
	runPrexy(t, config.Upstream{Name: "Devbox", Endpoint: "unix://" + srv.sock, Permissions: []string{"ssh-agent"}, SSHAgentSocket: agentSock}, logs)
	after, _, blockAfter := newSession(t, host, "after") // created while Prexy runs

	for _, s := range []struct{ session, block string }{{before, blockBefore}, {after, blockAfter}} {
		if !screenShows(t, host, s.session, s.block, "ssh-add -l", "prexy-test-key") {
			t.Fatalf("session %s: the forwarded agent's key is not listed", s.session)
		}
	}
	// The owner's local agent path never reaches the upstream.
	res, _ := host.Call(ctx(t), "session.list_blocks", map[string]string{"session_id": after})
	var bl struct {
		Blocks []struct {
			BlockID     string `json:"block_id"`
			CreatorName string `json:"creator_name"`
		} `json:"blocks"`
	}
	json.Unmarshal(res, &bl)
	for _, b := range bl.Blocks {
		if b.CreatorName == "com.superlogical.tunnel" {
			info, _ := host.Call(ctx(t), "com.superlogical.tunnel.info", map[string]string{"session_id": after, "block_id": b.BlockID})
			if strings.Contains(string(info), agentSock) || strings.Contains(string(info), "client_target") {
				t.Errorf("tunnel info reveals the local agent: %s", info)
			}
		}
	}
	// A session that goes away loses its forwarder.
	if _, err := host.Call(ctx(t), "session.destroy", map[string]string{"session_id": after}); err != nil {
		t.Fatal(err)
	}
}

func TestSSHAgentRefusedWithoutPermission(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("rex CLI not on PATH")
	}
	agentSock := testAgent(t, "prexy-test-key")
	srv := startRex(t, "noagent", "")
	host := agent(t, srv)
	sess, _, block := newSession(t, host, "work")
	logs := &logBuffer{}
	p := runPrexy(t, config.Upstream{Name: "Sandbox", Endpoint: "unix://" + srv.sock, Permissions: []string{"session.select"}}, logs)

	cmd := exec.Command(bin, "--autostart=false", "-S", "unix://"+p, "forward", "ssh-agent", "-s", sess)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	done := make(chan []byte, 1)
	go func() { out, _ := cmd.CombinedOutput(); done <- out }()
	select {
	case out := <-done:
		if !strings.Contains(string(out), "does not permit") {
			t.Fatalf("rex forward ssh-agent: %s", out)
		}
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		t.Fatal("rex forward ssh-agent kept running on an upstream without the permission")
	}
	// The terminal's own agent (no forward) answers at once, without the key.
	screen := screenAfter(t, host, sess, block, "timeout 10 ssh-add -l; echo done-$((6*7))", "done-42")
	if !strings.Contains(screen, "done-42") || strings.Contains(screen, "prexy-test-key") {
		t.Fatalf("screen after ssh-add -l:\n%s", screen)
	}
}
