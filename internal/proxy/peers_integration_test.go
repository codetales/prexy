package proxy_test

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/rex"
)

// With real servers: while a configured host has never been reachable, the
// other host's session.select is refused, and the refusal names the host
// that could not be checked. Once it is up the action goes through, and a
// short outage after that is covered by its last list.
func TestIntegrationUnreachablePeer(t *testing.T) {
	a := startRex(t, "a", "")
	c := startRex(t, "c", "")
	dir, err := os.MkdirTemp("", "pxu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// Host c is reached through a link that doesn't exist yet: it is down.
	link := filepath.Join(dir, "c.sock")
	cfg := &config.Config{Upstreams: []config.Upstream{
		{Name: "a", Listen: filepath.Join(dir, "pa.sock"), Endpoint: "unix://" + a.sock, Permissions: []string{"session.select"}},
		{Name: "c", Listen: filepath.Join(dir, "pc.sock"), Endpoint: "unix://" + link},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	p := proxy.New(cfg, slog.New(slog.NewTextHandler(logs, nil)), "test")
	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(runCtx) }()
	t.Cleanup(func() {
		stop()
		<-done
		if t.Failed() {
			t.Logf("prexy log:\n%s", tail(logs.String(), 4000))
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if conn, err := net.Dial("unix", cfg.Upstreams[0].Listen); err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("prexy did not start")
		}
	}
	w := &world{proxy: map[string]*rex.Server{"a": rex.NewServer(config.Endpoint{Scheme: "unix", Path: cfg.Upstreams[0].Listen})}}
	app, rec := w.connectApp(t, "a", "")
	appID := app.Welcome.Client.ID
	agentA := agent(t, a)
	sessA, _, _ := newSession(t, agentA, "a-work")
	sel := func() error {
		return perform(t, agentA, appID, "session.select", map[string]string{"session_id": sessA}, nil)
	}

	err = sel()
	if code(err) != "refused" || !strings.Contains(err.Error(), `host "c" can't be reached`) || !strings.Contains(err.Error(), "nothing was done") {
		t.Fatalf("host c never reached: %v, want a refusal that names it", err)
	}
	if n := len(rec.ofType("client_perform_requested")); n != 0 {
		t.Fatalf("the client received %d refused requests", n)
	}
	if !strings.Contains(logs.String(), `peers="c=unknown"`) {
		t.Errorf("the log does not say how host c was checked")
	}

	if err := os.Symlink(c.sock, link); err != nil {
		t.Fatal(err)
	}
	if err := sel(); err != nil {
		t.Fatalf("host c up: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := sel(); err != nil {
		t.Fatalf("host c down again, its list fresh: %v", err)
	}
	rec.waitFor(t, "client_perform_requested", 2)
	for _, want := range []string{`peers="c=live"`, `peers="c=cached(`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log lacks %q", want)
		}
	}
}
