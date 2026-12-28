package proxy_test

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/rex"
)

// With real servers: a configured upstream that can't be reached does not hold
// up another upstream's session.select.
func TestIntegrationUnreachableHostDoesNotBlock(t *testing.T) {
	a := startRex(t, "a", "")
	dir, err := os.MkdirTemp("", "pxu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// Upstream c is reached through a socket that doesn't exist: it is down.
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
			t.Logf("Prexy log:\n%s", tail(logs.String(), 4000))
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if conn, err := net.Dial("unix", cfg.Upstreams[0].Listen); err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Prexy did not start")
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

	if err := sel(); err != nil {
		t.Fatalf("while upstream c is down: %v", err)
	}
	rec.waitFor(t, "client_perform_requested", 1)
}
