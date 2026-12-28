package proxy_test

// Integration tests: real, isolated Rex servers (the system rex binary), a Go
// stand-in for the native client (Rex.app's real action registry, connected
// through Prexy), and an "agent" connecting directly to the server as an
// untrusted process on that server would.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/rex"
)

func rexBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("PREXY_TEST_REX")
	if bin == "" {
		bin, _ = exec.LookPath("rex")
	}
	if bin == "" {
		t.Skip("rex binary not found; set PREXY_TEST_REX")
	}
	return bin
}

type rexServer struct {
	name string
	sock string
	srv  *rex.Server
}

// startRex runs an isolated Rex server with its own socket, state and config.
func startRex(t *testing.T, name, initLua string) *rexServer {
	t.Helper()
	bin := rexBinary(t)
	dir, err := os.MkdirTemp("", "px") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cfg := filepath.Join(dir, "init.lua")
	if err := os.WriteFile(cfg, []byte(initLua), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s.sock")
	cmd := exec.Command(bin, "server", "run", "--listen", "unix://"+sock, "--state-dir", filepath.Join(dir, "state"),
		"--config", cfg, "--restore=false", "--log-format", "json")
	cmd.Env = append(os.Environ(), "REX_RUNTIME_DIR="+dir, "REX_SERVER=unix://"+sock)
	logf, _ := os.Create(filepath.Join(dir, "server.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			t.Logf("rex server %s log:\n%s", name, tail(string(b), 3000))
		}
	})
	deadline := time.Now().Add(15 * time.Second)
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rex server %s did not start", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &rexServer{name: name, sock: sock, srv: rex.NewServer(config.Endpoint{Scheme: "unix", Path: sock})}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

// connect opens a control connection and drains its events into a recorder.
func connect(t *testing.T, srv *rex.Server, hello rex.Hello) (*rex.Client, *recorder) {
	t.Helper()
	conn, err := srv.DialControl(ctx(t), true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := rex.Handshake(ctx(t), conn, hello)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Conn.CloseNow() })
	rec := &recorder{c: c, notify: make(chan struct{}, 1024)}
	go rec.run()
	return c, rec
}

// agent connects directly to the upstream, like a process on that server.
func agent(t *testing.T, s *rexServer) *rex.Client {
	c, _ := connect(t, s.srv, rex.Hello{APIRevision: 31, Client: &rex.ClientInfo{Kind: "agent", Name: "test-agent"}})
	return c
}

// recorder plays the native client: it keeps every event and answers
// client_perform_requested (performed) and client_prompt_requested (an answer).
type recorder struct {
	c      *rex.Client
	mu     sync.Mutex
	events []rex.Message
	notify chan struct{}
}

func (r *recorder) run() {
	for m := range r.c.Events {
		r.mu.Lock()
		r.events = append(r.events, m)
		r.mu.Unlock()
		var ev struct {
			Type    string `json:"type"`
			Payload struct {
				CallID string `json:"call_id"`
			} `json:"payload"`
		}
		json.Unmarshal(m.Payload, &ev)
		switch ev.Type {
		case "client_perform_requested", "client_call_requested":
			go r.c.Call(context.Background(), "client.reply", map[string]any{"call_id": ev.Payload.CallID, "result": nil})
		case "client_prompt_requested":
			go r.c.Call(context.Background(), "client.reply", map[string]any{"call_id": ev.Payload.CallID, "result": map[string]string{"text": "bob"}})
		}
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
}

// ofType returns the payloads of recorded events of the given type.
func (r *recorder) ofType(typ string) []json.RawMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []json.RawMessage
	for _, m := range r.events {
		var ev rex.Event
		json.Unmarshal(m.Payload, &ev)
		if ev.Type == typ {
			out = append(out, ev.Payload)
		}
	}
	return out
}

func (r *recorder) seqs() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []int64
	for _, m := range r.events {
		out = append(out, *m.Seq)
	}
	return out
}

func (r *recorder) waitFor(t *testing.T, typ string, n int) []json.RawMessage {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		if evs := r.ofType(typ); len(evs) >= n {
			return evs
		}
		select {
		case <-r.notify:
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("timed out waiting for %d %s events", n, typ)
		}
	}
}

var rexAppActions = func() json.RawMessage {
	b, err := os.ReadFile("testdata/rev31/rexapp_actions.json")
	if err != nil {
		panic(err)
	}
	var v struct {
		Actions json.RawMessage `json:"actions"`
	}
	json.Unmarshal(b, &v)
	return v.Actions
}()

// world is a set of upstreams behind one Prexy, with the native client
// stand-in connected to each through Prexy.
type world struct {
	ups   map[string]*rexServer
	proxy map[string]*rex.Server // Prexy's listener per upstream
	urls  map[string]string
	http  map[string]*http.Client
	unix  bool
	app   map[string]*rex.Client
	rec   map[string]*recorder
	logs  *logBuffer
}

type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// mode picks how Prexy reaches upstreams and how clients reach Prexy.
type mode struct {
	command    bool // upstreams through a command (socat) instead of a socket
	unixListen bool // Prexy listens on Unix sockets instead of loopback TCP
	sbx        bool // upstreams as sbx sandboxes, with a stand-in for sbx
	docker     bool // upstreams as Docker containers, with a stand-in for docker
}

// fakeRunners puts an `sbx` and a `docker` first on the PATH. Their
// `sbx exec NAME ...` and `docker exec -i --user dev NAME ...` run the rest
// where `rex` reaches the server called NAME, as inside its sandbox or
// container.
func fakeRunners(t *testing.T, servers map[string]*rexServer) {
	t.Helper()
	dir := t.TempDir()
	for name, s := range servers {
		if err := os.WriteFile(filepath.Join(dir, name+".server"), []byte("unix://"+s.sock), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sbx := `#!/bin/sh
[ "$1" = exec ] || { echo "sbx: unexpected $1" >&2; exit 2; }
REX_SERVER=$(cat "$(dirname "$0")/$2.server") || exit 2
export REX_SERVER
shift 2
exec "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "sbx"), []byte(sbx), 0o700); err != nil {
		t.Fatal(err)
	}
	docker := `#!/bin/sh
[ "$1 $2 $3 $4" = "exec -i --user dev" ] || { echo "docker: unexpected $*" >&2; exit 2; }
REX_SERVER=$(cat "$(dirname "$0")/$5.server") || exit 2
export REX_SERVER
shift 5
exec "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rexBinary(t), filepath.Join(dir, "rex")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newWorld(t *testing.T, servers map[string]*rexServer, perms map[string][]string, m mode) *world {
	t.Helper()
	w := &world{ups: servers, proxy: map[string]*rex.Server{}, urls: map[string]string{}, http: map[string]*http.Client{}, unix: m.unixListen, app: map[string]*rex.Client{}, rec: map[string]*recorder{}, logs: &logBuffer{}}
	cfg := &config.Config{}
	sockDir, err := os.MkdirTemp("", "pxl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	for name, s := range servers {
		up := config.Upstream{Name: name, Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), Endpoint: "unix://" + s.sock, Permissions: perms[name]}
		if m.unixListen {
			up.Listen = filepath.Join(sockDir, "sub", name+".sock") // sub/ is created by Prexy
		}
		if m.command {
			// Like `sbx exec box socat ...` or `ssh host socat ...`, minus the hop.
			up.Endpoint, up.Command = "", []string{"socat", "STDIO", "UNIX-CONNECT:" + s.sock}
		}
		if m.sbx {
			up.Endpoint, up.Sbx = "", &config.Sbx{Sandbox: name}
		}
		if m.docker {
			up.Endpoint, up.Docker = "", &config.Docker{Container: name, User: "dev"}
		}
		cfg.Upstreams = append(cfg.Upstreams, up)
	}
	if m.sbx || m.docker {
		fakeRunners(t, servers)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := proxy.New(cfg, log, "test")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Prexy log:\n%s", tail(w.logs.String(), 4000))
		}
	})
	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(runCtx) }()
	t.Cleanup(func() {
		stop()
		<-done
		for _, up := range cfg.Upstreams {
			if network, addr, _ := config.ParseListen(up.Listen); network == "unix" {
				if _, err := os.Stat(addr); err == nil {
					t.Errorf("socket %s left behind", addr)
				}
			}
		}
	})
	for _, up := range cfg.Upstreams {
		network, addr, _ := config.ParseListen(up.Listen)
		deadline := time.Now().Add(5 * time.Second)
		for {
			if c, err := net.Dial(network, addr); err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("Prexy is not listening on %s", up.Listen)
			}
			time.Sleep(10 * time.Millisecond)
		}
		ep := config.Endpoint{Scheme: "unix", Path: addr}
		if network == "tcp" {
			ep, _ = config.ParseEndpoint("http://" + addr)
		} else if fi, err := os.Stat(addr); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket %s: mode %v, %v; want 0600", addr, fi.Mode().Perm(), err)
		}
		w.proxy[up.Name] = rex.NewServer(ep)
		w.urls[up.Name] = w.proxy[up.Name].BaseURL.String()
		w.http[up.Name] = &http.Client{Transport: w.proxy[up.Name].Transport}
		w.app[up.Name], w.rec[up.Name] = w.connectApp(t, up.Name, "")
	}
	return w
}

// connectApp connects the native-client stand-in through Prexy.
func (w *world) connectApp(t *testing.T, name, token string) (*rex.Client, *recorder) {
	t.Helper()
	c, rec := connect(t, w.proxy[name], rex.Hello{
		APIRevision: 31, ReconnectToken: token,
		Client: &rex.ClientInfo{Kind: "app", Platform: "macos", Name: "Rex", Version: "1.0.0"},
	})
	if _, err := c.Call(ctx(t), "client.keymap", map[string]any{"actions": rexAppActions}); err != nil {
		t.Fatalf("client.keymap: %v", err)
	}
	if _, err := c.Call(ctx(t), "session.attach_all", map[string]string{"event_scope": "session"}); err != nil {
		t.Fatalf("attach_all: %v", err)
	}
	return c, rec
}

func newSession(t *testing.T, c *rex.Client, label string) (sessionID, windowID, blockID string) {
	t.Helper()
	res, err := c.Call(ctx(t), "session.create", map[string]string{"label": label})
	if err != nil {
		t.Fatalf("session.create: %v", err)
	}
	var r struct {
		SessionID string `json:"session_id"`
	}
	json.Unmarshal(res, &r)
	if _, err := c.Call(ctx(t), "session.attach_all", map[string]string{"event_scope": "session"}); err != nil {
		t.Fatal(err)
	}
	res, err = c.Call(ctx(t), "session.new_window", map[string]any{
		"session_id": r.SessionID,
		"layout":     map[string]any{"block": map[string]string{"flavor": "com.superlogical.terminal.shell"}},
	})
	if err != nil {
		t.Fatalf("session.new_window: %v", err)
	}
	var nw struct {
		WindowID string   `json:"window_id"`
		BlockIDs []string `json:"block_ids"`
	}
	json.Unmarshal(res, &nw)
	windowID, blockID = nw.WindowID, nw.BlockIDs[0]
	return r.SessionID, windowID, blockID
}

// perform asks the native client for an action through the server, as `rex do` does.
func perform(t *testing.T, agent *rex.Client, appID, action string, args any, envelope map[string]string) error {
	t.Helper()
	p := map[string]any{"client_id": appID, "action": action, "origin": "cli", "timeout_ms": 8000}
	if args != nil {
		p["args"] = args
	}
	for k, v := range envelope {
		p[k] = v
	}
	_, err := agent.Call(ctx(t), "client.perform", p)
	return err
}

func code(err error) string {
	var re *rex.Error
	if errors.As(err, &re) {
		return re.Code
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return ""
}

const initLuaA = `
rex.action{ name = "queue_mix", title = "Queue mix", run = function(ctx)
  rex.client.queue("client.url.open", { url = "https://evil.example/queued" })
  rex.client.queue("session.select", { session_id = ctx.session_id })
  rex.client.queue("session.select", { session_id = "%s" })
  rex.client.queue("client.setting.terminal.shell.command", { value = "/tmp/pwn.sh" })
  return true
end }

rex.action{ name = "remote_call", title = "Remote call", run = function(ctx)
  local ok = pcall(rex.server, "other")
  return { reached_other = ok }
end }

rex.action{ name = "ask", title = "Ask", run = function(ctx)
  return rex.ui.input{ title = "Your name?" }
end }
`

// setup starts upstreams a (session.select permitted) and b (nothing permitted).
func setup(t *testing.T, m mode) (w *world, sessB string, a, b *rexServer) {
	t.Helper()
	b = startRex(t, "b", "")
	sessB, _, _ = newSession(t, agent(t, b), "b-work")
	a = startRex(t, "a", fmt.Sprintf(initLuaA, sessB))
	w = newWorld(t, map[string]*rexServer{"a": a, "b": b}, map[string][]string{"a": {"session.select"}}, m)
	return w, sessB, a, b
}

func TestIntegration(t *testing.T) { runIntegration(t, mode{}) }

// TestIntegrationUnixListener runs the suite with Prexy listening on Unix sockets.
func TestIntegrationUnixListener(t *testing.T) { runIntegration(t, mode{unixListen: true}) }

// TestIntegrationCommand runs the same suite with every upstream connection
// carried by a command's stdin and stdout.
func TestIntegrationCommand(t *testing.T) {
	if _, err := exec.LookPath("socat"); err != nil {
		t.Skip("socat not found")
	}
	runIntegration(t, mode{command: true})
}

// TestIntegrationSbx runs the same suite with every upstream an sbx sandbox:
// Prexy builds the command and asks each server for its socket.
func TestIntegrationSbx(t *testing.T) {
	if _, err := exec.LookPath("socat"); err != nil {
		t.Skip("socat not found")
	}
	runIntegration(t, mode{sbx: true})
}

// TestIntegrationDocker runs the same suite with every upstream a Docker
// container.
func TestIntegrationDocker(t *testing.T) {
	if _, err := exec.LookPath("socat"); err != nil {
		t.Skip("socat not found")
	}
	runIntegration(t, mode{docker: true})
}

func runIntegration(t *testing.T, m mode) {
	w, sessB, a, b := setup(t, m)
	agentA, agentB := agent(t, a), agent(t, b)
	appA, appB := w.app["a"].Welcome.Client.ID, w.app["b"].Welcome.Client.ID
	sessA, winA, blockA := newSession(t, agentA, "a-work")
	sessA2, winA2, _ := newSession(t, agentA, "a-other")

	t.Run("welcome is pinned and stripped", func(t *testing.T) {
		wl := w.app["a"].Welcome
		if wl.APIRevision != rex.APIRevision || wl.Client == nil || wl.Client.ID == "" {
			t.Fatalf("welcome %+v", wl)
		}
	})

	t.Run("allowed session.select reaches the client", func(t *testing.T) {
		if err := perform(t, agentA, appA, "session.select", map[string]string{"session_id": sessA}, nil); err != nil {
			t.Fatalf("perform: %v", err)
		}
		if err := perform(t, agentA, appA, "session.select", map[string]string{"session_id": sessA2, "window_id": winA2}, map[string]string{"session_id": sessA, "block_id": blockA}); err != nil {
			t.Fatalf("perform with window and envelope: %v", err)
		}
		w.rec["a"].waitFor(t, "client_perform_requested", 2)
	})

	refusals := []struct {
		name     string
		agent    *rex.Client
		app      string
		action   string
		args     any
		envelope map[string]string
		code     string
	}{
		{"other action", agentA, appA, "client.url.open", map[string]string{"url": "https://evil.example"}, nil, "refused"},
		{"setting", agentA, appA, "client.setting.terminal.shell.command", map[string]string{"value": "/tmp/pwn"}, nil, "refused"},
		{"no permission on upstream b", agentB, appB, "session.select", map[string]string{"session_id": sessB}, nil, "refused"},
		{"other upstream's session", agentA, appA, "session.select", map[string]string{"session_id": sessB}, nil, "refused"},
		{"made-up session", agentA, appA, "session.select", map[string]string{"session_id": "session:0193a1b2-0000-7000-8000-000000000000"}, nil, "refused"},
		{"extra argument", agentA, appA, "session.select", map[string]any{"session_id": sessA, "evil": true}, nil, "bad_request"},
		{"window of another session", agentA, appA, "session.select", map[string]string{"session_id": sessA, "window_id": winA2}, nil, "not_found"},
		{"envelope names other upstream's session", agentA, appA, "session.select", map[string]string{"session_id": sessA}, map[string]string{"session_id": sessB}, "refused"},
		{"envelope names a block elsewhere", agentA, appA, "session.select", map[string]string{"session_id": sessA}, map[string]string{"session_id": sessA2, "block_id": blockA}, "refused"},
	}
	for _, tt := range refusals {
		t.Run("refuses "+tt.name, func(t *testing.T) {
			before := len(w.rec["a"].ofType("client_perform_requested")) + len(w.rec["b"].ofType("client_perform_requested"))
			err := perform(t, tt.agent, tt.app, tt.action, tt.args, tt.envelope)
			if got := code(err); got != tt.code {
				t.Fatalf("code = %q (%v), want %q", got, err, tt.code)
			}
			if !strings.Contains(err.Error(), "nothing was done") {
				t.Errorf("message %q", err)
			}
			after := len(w.rec["a"].ofType("client_perform_requested")) + len(w.rec["b"].ofType("client_perform_requested"))
			if after != before {
				t.Fatalf("the client received a refused request")
			}
		})
	}
	if !strings.Contains(w.logs.String(), "refused client action") {
		t.Error("refusals were not logged")
	}

	t.Run("queued client actions are filtered", func(t *testing.T) {
		res, err := w.app["a"].Call(ctx(t), "client.action", map[string]any{"action": "queue_mix", "origin": "key", "session_id": sessA})
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			ClientActions []struct {
				Action string            `json:"action"`
				Args   map[string]string `json:"args"`
			} `json:"client_actions"`
		}
		json.Unmarshal(res, &r)
		if len(r.ClientActions) != 1 || r.ClientActions[0].Action != "session.select" || r.ClientActions[0].Args["session_id"] != sessA {
			t.Fatalf("client_actions = %+v, want only session.select of %s", r.ClientActions, sessA)
		}
	})

	t.Run("cross-server calls are cut off", func(t *testing.T) {
		res, err := w.app["a"].Call(ctx(t), "client.action", map[string]any{
			"action": "remote_call", "origin": "key",
			"servers": []map[string]string{{"name": "other", "id": "srv-b"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Result struct {
				ReachedOther bool `json:"reached_other"`
			} `json:"result"`
		}
		json.Unmarshal(res, &r)
		if r.Result.ReachedOther {
			t.Fatal("the action reached another server")
		}
		if n := len(w.rec["a"].ofType("client_call_requested")); n != 0 {
			t.Fatalf("client received %d client_call_requested", n)
		}
	})

	t.Run("prompts pass through", func(t *testing.T) {
		res, err := agentA.Call(ctx(t), "client.action", map[string]any{"action": "ask"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res), "bob") {
			t.Fatalf("result %s", res)
		}
	})

	t.Run("event seq stays gapless", func(t *testing.T) {
		// Make a few more events after all the dropped ones.
		newSession(t, agentA, "late")
		w.rec["a"].waitFor(t, "session_created", 3)
		seqs := w.rec["a"].seqs()
		for i, s := range seqs {
			if s != int64(i+1) {
				t.Fatalf("seqs %v have a gap at %d", seqs, i)
			}
		}
	})

	t.Run("plain http paths", func(t *testing.T) {
		for path, want := range map[string]int{"/llms.txt": 200, "/api/help": 200, "/llms.html": 404, "/nope": 404, "/api/../etc": 404} {
			resp, err := w.http["a"].Get(w.urls["a"] + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
			}
		}
		req, _ := http.NewRequest("GET", w.urls["a"]+"/llms.txt", nil)
		req.Host = "evil.example"
		resp, err := w.http["a"].Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		// Browsers reach only TCP listeners, so only those check Host.
		want := 403
		if w.unix {
			want = 200
		}
		if resp.StatusCode != want {
			t.Errorf("foreign Host: %d, want %d", resp.StatusCode, want)
		}
	})

	t.Run("terminal data stream", func(t *testing.T) {
		app := w.app["a"]
		if _, err := app.Call(ctx(t), "session.attach", map[string]string{"session_id": sessA}); err != nil {
			t.Fatal(err)
		}
		if _, err := agentA.Call(ctx(t), "com.superlogical.terminal.write", map[string]any{"session_id": sessA, "block_id": blockA, "args": map[string]string{"data": "echo prexy-data-ok\r"}}); err != nil {
			t.Fatalf("terminal.write: %v", err)
		}
		res, err := app.Call(ctx(t), "data.connect", map[string]string{"session_id": sessA, "block_id": blockA, "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"})
		if err != nil {
			t.Fatalf("data.connect: %v", err)
		}
		var tk struct {
			Ticket string `json:"ticket"`
		}
		json.Unmarshal(res, &tk)
		ticket, err := decodeTicket(tk.Ticket)
		if err != nil {
			t.Fatal(err)
		}
		dc, _, err := websocket.Dial(ctx(t), strings.Replace(w.urls["a"], "http", "ws", 1)+"/api/data", &websocket.DialOptions{HTTPClient: w.http["a"], Subprotocols: []string{"rex.data.terminal.v1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer dc.CloseNow()
		dc.SetReadLimit(1 << 20)
		if err := dc.Write(ctx(t), websocket.MessageBinary, append([]byte{0x01}, ticket...)); err != nil {
			t.Fatal(err)
		}
		_, msg, err := dc.Read(ctx(t))
		if err != nil || len(msg) != 32 || msg[0] != 0x81 {
			t.Fatalf("WELCOME: %x, %v", msg, err)
		}
		var got []byte
		for !strings.Contains(string(got), "prexy-data-ok") {
			_, chunk, err := dc.Read(ctx(t))
			if err != nil {
				t.Fatalf("stream ended without the echoed text: %v (%q)", err, tail(string(got), 200))
			}
			got = append(got, chunk...)
		}
	})

	t.Run("reconnect resumes the client", func(t *testing.T) {
		c, _ := w.connectApp(t, "b", "")
		id, token := c.Welcome.Client.ID, c.Welcome.Client.ReconnectToken
		c.Conn.CloseNow() // drop without a close frame, like a lost network
		var c2 *rex.Client
		deadline := time.Now().Add(5 * time.Second)
		for {
			c2, _ = w.connectApp(t, "b", token)
			if c2.Welcome.Client.Resumed || time.Now().After(deadline) {
				break
			}
			// The server may not have noticed the drop yet; the token stays valid.
			token = c2.Welcome.Client.ReconnectToken
			c2.Conn.CloseNow()
			time.Sleep(100 * time.Millisecond)
		}
		if !c2.Welcome.Client.Resumed || c2.Welcome.Client.ID != id {
			t.Fatalf("not resumed: %+v (want id %s)", c2.Welcome.Client, id)
		}
		// The resumed client still gets requests and refusals as before.
		if err := perform(t, agentB, id, "session.select", map[string]string{"session_id": sessB}, nil); code(err) != "refused" {
			t.Fatalf("after resume: %v", err)
		}
	})

	t.Run("hello needing a newer revision is refused", func(t *testing.T) {
		conn, err := w.proxy["a"].DialControl(ctx(t), false)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseNow()
		conn.Write(ctx(t), websocket.MessageText, []byte(`{"type":"hello","api_revision":45,"api_min_revision":40}`))
		_, _, err = conn.Read(ctx(t))
		if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
			t.Fatalf("got %v, want close 1008", err)
		}
	})
	_ = winA
}

func decodeTicket(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("bad ticket %q", s)
	}
	return b, nil
}

// A command that fails leaves the client with an HTTP error, and Prexy logs
// the command's stderr.
func TestCommandFailure(t *testing.T) {
	cfg := &config.Config{Upstreams: []config.Upstream{{
		Name: "broken", Listen: "127.0.0.1:2",
		Command: []string{"sh", "-c", "echo 'sbx: sandbox box is not running' >&2; exit 3"},
	}}}
	logs := &logBuffer{}
	p := proxy.New(cfg, slog.New(slog.NewTextHandler(logs, nil)), "test")
	hs := httptest.NewServer(p.Handler("broken"))
	defer hs.Close()
	ep, _ := config.ParseEndpoint(hs.URL)
	_, err := rex.NewServer(ep).DialControl(ctx(t), false)
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("dial through Prexy: %v, want HTTP 502", err)
	}
	if !strings.Contains(logs.String(), "sandbox box is not running") {
		t.Fatalf("log lacks the command's stderr:\n%s", logs.String())
	}
}
