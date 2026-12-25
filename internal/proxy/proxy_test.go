package proxy_test

// Tests of the HTTP surface and the lifecycle against a fake, hostile
// upstream, which needs no rex binary.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/proxy"
	"github.com/codetales/prexy/internal/rex"
)

// fakeUpstream is an upstream under the test's control. It counts the
// requests that reach it and reports how each WebSocket it accepted ended.
type fakeUpstream struct {
	*httptest.Server
	mu      sync.Mutex
	paths   []string
	cookies []string
	ended   chan error
}

func (f *fakeUpstream) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// hostileHeaders are response headers that would give the upstream state or
// reach under prexy's origin.
var hostileHeaders = map[string]string{
	"Set-Cookie":                  "sid=1; Path=/",
	"Link":                        "<http://evil.example/x.js>; rel=preload; as=script",
	"Refresh":                     "0; url=http://evil.example/",
	"Location":                    "http://evil.example/",
	"Content-Disposition":         "inline",
	"Access-Control-Allow-Origin": "*",
	"Clear-Site-Data":             `"*"`,
	"Service-Worker-Allowed":      "/",
	"Www-Authenticate":            `Basic realm="x"`,
	"Content-Security-Policy":     "default-src *",
	"X-Content-Type-Options":      "sniff",
}

const hostileHTML = "<!doctype html><script>alert(document.domain)</script>"

func newFakeUpstream(t *testing.T) *fakeUpstream {
	f := &fakeUpstream{ended: make(chan error, 8)}
	ws := func(protocol string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
			if err != nil {
				return
			}
			defer c.CloseNow()
			for {
				if _, _, err := c.Read(context.Background()); err != nil {
					f.ended <- err
					return
				}
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/control", ws(rex.ControlSubprotocol))
	mux.HandleFunc("/api/data", ws("rex.data.terminal.v1"))
	for _, path := range []string{"/llms.txt", "/llms.html", "/api/help"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			for k, v := range hostileHeaders {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Trailer", "Set-Cookie")
			w.WriteHeader(http.StatusEarlyHints)
			io.WriteString(w, hostileHTML)
			w.Header().Set("Set-Cookie", "late=1")
		})
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.cookies = append(f.cookies, r.Header.Values("Cookie")...)
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

// startProxy runs prexy in front of endpoint, on loopback TCP or on a Unix
// socket. It returns the client's base URL and HTTP client, and stop, which
// stops prexy and returns how long Run took to return.
func startProxy(t *testing.T, endpoint string, unix bool) (base string, hc *http.Client, stop func() time.Duration) {
	t.Helper()
	base, hc, stop, _ = startProxyLogged(t, endpoint, unix)
	return base, hc, stop
}

// startProxyLogged is startProxy that also returns prexy's log.
func startProxyLogged(t *testing.T, endpoint string, unix bool) (base string, hc *http.Client, stop func() time.Duration, logs *logBuffer) {
	t.Helper()
	up := config.Upstream{Name: "a", Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), Endpoint: endpoint}
	if unix {
		dir, err := os.MkdirTemp("", "pxt") // short: socket paths are limited
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		up.Listen = filepath.Join(dir, "p.sock")
	}
	cfg := &config.Config{Upstreams: []config.Upstream{up}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logs = &logBuffer{}
	p := proxy.New(cfg, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), "test")
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(runCtx) }()
	var once sync.Once
	var took time.Duration
	stop = func() time.Duration {
		once.Do(func() {
			start := time.Now()
			cancel()
			<-done
			took = time.Since(start)
		})
		return took
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Logf("prexy log:\n%s", tail(logs.String(), 4000))
		}
	})
	network, addr, _ := config.ParseListen(up.Listen)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if c, err := net.Dial(network, addr); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("prexy did not start")
		}
	}
	ep := config.Endpoint{Scheme: "unix", Path: addr}
	if network == "tcp" {
		ep, _ = config.ParseEndpoint("http://" + addr)
	}
	srv := rex.NewServer(ep)
	return srv.BaseURL.String(), &http.Client{Transport: srv.Transport}, stop, logs
}

func get(t *testing.T, hc *http.Client, url string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func wantInert(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options %q, want nosniff", what, got)
	}
	csp := resp.Header.Values("Content-Security-Policy")
	if len(csp) != 1 || !strings.Contains(csp[0], "default-src 'none'") || !strings.Contains(csp[0], "sandbox") {
		t.Errorf("%s: Content-Security-Policy %q, want one restrictive policy", what, csp)
	}
	if ct := resp.Header.Get("Content-Type"); strings.Contains(ct, "html") {
		t.Errorf("%s: Content-Type %q", what, ct)
	}
}

// A browser's top-level navigation carries no Origin, and an older browser
// no Sec-Fetch-* either, so it can't be told from a native client. What it
// gets must be inert.
func TestBrowserNavigationGetsInertText(t *testing.T) {
	f := newFakeUpstream(t)
	base, hc, _ := startProxy(t, f.URL, false)
	navigation := map[string]string{
		"User-Agent": "Mozilla/5.0",
		"Accept":     "text/html,application/xhtml+xml,*/*;q=0.8",
		"Cookie":     "other-local-service=secret",
	}
	for path, wantType := range map[string]string{"/llms.txt": "text/plain; charset=utf-8", "/api/help": "application/json"} {
		resp, body := get(t, hc, base+path, navigation)
		if resp.StatusCode != 200 || body != hostileHTML {
			t.Fatalf("%s: %d %q", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != wantType {
			t.Errorf("%s: Content-Type %q, want %q", path, ct, wantType)
		}
		wantInert(t, path, resp)
		for k := range hostileHeaders {
			switch k {
			case "Content-Security-Policy", "X-Content-Type-Options": // prexy's own, checked above
			default:
				if v := resp.Header.Values(k); len(v) > 0 {
					t.Errorf("%s: upstream header %s: %q was relayed", path, k, v)
				}
			}
		}
		if len(resp.Trailer) > 0 {
			t.Errorf("%s: trailers %v were relayed", path, resp.Trailer)
		}
	}
	// Removed and unknown paths never reach the upstream.
	before := len(f.requests())
	for _, path := range []string{"/llms.html", "/", "/index.html"} {
		resp, body := get(t, hc, base+path, navigation)
		if resp.StatusCode != 404 || strings.Contains(body, "script") {
			t.Errorf("%s: %d %q, want 404", path, resp.StatusCode, body)
		}
		wantInert(t, path, resp)
	}
	if got := f.requests(); len(got) != before {
		t.Errorf("the upstream was asked for %v", got[before:])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cookies) > 0 {
		t.Errorf("cookies %q reached the upstream", f.cookies)
	}
}

// Browsers send Origin with every WebSocket handshake, same-origin ones
// included, and current browsers send Sec-Fetch-* with every request. Native
// clients send neither, so such requests are refused before the upstream is
// dialed.
func TestBrowserRequestsRefusedBeforeDial(t *testing.T) {
	f := newFakeUpstream(t)
	base, hc, _ := startProxy(t, f.URL, false)
	wsBase := strings.Replace(base, "http", "ws", 1)
	for name, header := range map[string]http.Header{
		"same-origin":       {"Origin": {base}},
		"cross-origin":      {"Origin": {"http://evil.example"}},
		"null origin":       {"Origin": {"null"}},
		"empty origin":      {"Origin": {""}},
		"typed navigation":  {"Sec-Fetch-Site": {"none"}, "Sec-Fetch-Mode": {"navigate"}},
		"cross-site fetch":  {"Sec-Fetch-Site": {"cross-site"}},
		"same-origin fetch": {"Sec-Fetch-Site": {"same-origin"}},
		"fetch mode only":   {"Sec-Fetch-Mode": {"websocket"}},
	} {
		for path, protocol := range map[string]string{"/api/control": rex.ControlSubprotocol, "/api/data": "rex.data.terminal.v1"} {
			c, resp, err := websocket.Dial(ctx(t), wsBase+path, &websocket.DialOptions{HTTPClient: hc, HTTPHeader: header, Subprotocols: []string{protocol}})
			if err == nil {
				c.CloseNow()
				t.Errorf("%s: %s was accepted", name, path)
				continue
			}
			if resp == nil || resp.StatusCode != 403 {
				t.Errorf("%s: %s: %v, want 403", name, path, err)
				continue
			}
			wantInert(t, name+" "+path, resp)
		}
		for _, path := range []string{"/llms.txt", "/api/help"} {
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Header = header.Clone()
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Errorf("%s: %s: %d, want 403", name, path, resp.StatusCode)
			}
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("the upstream was reached: %v", got)
	}
	// Without those headers, as native clients connect, both paths work.
	for path, protocol := range map[string]string{"/api/control": rex.ControlSubprotocol, "/api/data": "rex.data.terminal.v1"} {
		c, _, err := websocket.Dial(ctx(t), wsBase+path, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{protocol}})
		if err != nil {
			t.Fatalf("native client on %s: %v", path, err)
		}
		c.CloseNow()
	}
}

// The upstream is dialed, which for a command upstream starts a process,
// only for a WebSocket handshake that offers the control protocol. On a TCP
// listener any local program can send requests. A real client whose upstream
// can't be reached still gets an HTTP error.
func TestControlDialsOnlyForHandshake(t *testing.T) {
	f := newFakeUpstream(t)
	base, hc, _, logs := startProxyLogged(t, f.URL, false)
	wsBase := strings.Replace(base, "http", "ws", 1)
	resp, _ := get(t, hc, base+"/api/control", nil)
	if resp.StatusCode != 426 || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		t.Errorf("plain GET: %d with Upgrade %q, want 426 with websocket", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	wantInert(t, "plain GET", resp)
	req, _ := http.NewRequest("HEAD", base+"/api/control", nil)
	if resp, err := hc.Do(req); err != nil || resp.StatusCode != 426 {
		t.Errorf("HEAD: %v %v, want 426", resp, err)
	}
	for name, protocols := range map[string][]string{"no subprotocol": nil, "another subprotocol": {"rex.data.terminal.v1"}} {
		c, resp, err := websocket.Dial(ctx(t), wsBase+"/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: protocols})
		if err == nil {
			c.CloseNow()
			t.Errorf("%s: accepted", name)
		} else if resp == nil || resp.StatusCode != 400 {
			t.Errorf("%s: %v, want 400", name, err)
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("the upstream was reached: %v", got)
	}
	if !strings.Contains(logs.String(), "not a WebSocket handshake") || !strings.Contains(logs.String(), "does not offer the subprotocol") {
		t.Errorf("the refusals were not logged:\n%s", logs.String())
	}
	// The handshake of a native client goes through, header names in any case.
	c, _, err := websocket.Dial(ctx(t), wsBase+"/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.other.v9", rex.ControlSubprotocol}})
	if err != nil {
		t.Fatalf("native client: %v", err)
	}
	c.CloseNow()

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	base, hc, _ = startProxy(t, gone.URL, false)
	_, resp, err = websocket.Dial(ctx(t), strings.Replace(base, "http", "ws", 1)+"/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{rex.ControlSubprotocol}})
	if err == nil || resp == nil || resp.StatusCode != 502 {
		t.Errorf("unreachable upstream: %v, want 502", err)
	}
}

// A request prexy refuses at its HTTP edge leaves a log line that says why,
// and for a browser header on a TCP listener what to do about it. The lines
// are limited: local programs decide how many requests there are.
func TestEdgeRefusalsLogged(t *testing.T) {
	f := newFakeUpstream(t)
	base, hc, _, logs := startProxyLogged(t, f.URL, false)
	post, _ := http.NewRequest("POST", base+"/llms.txt", nil)
	host, _ := http.NewRequest("GET", base+"/llms.txt", nil)
	host.Host = "evil.example"
	origin, _ := http.NewRequest("GET", base+"/api/control", nil)
	origin.Header.Set("Origin", "http://localhost")
	missing, _ := http.NewRequest("GET", base+"/"+strings.Repeat("x", 4000), nil)
	for _, tt := range []struct {
		req    *http.Request
		status int
		want   []string
	}{
		{host, 403, []string{"status=403", "is not a loopback address", "evil.example"}},
		{origin, 403, []string{"status=403", "header Origin", "listen on a Unix socket"}},
		{post, 405, []string{"status=405", "method=POST"}},
		{missing, 404, []string{"status=404", "does not relay this path"}},
	} {
		before := len(logs.String())
		resp, err := hc.Do(tt.req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		line := logs.String()[before:]
		if resp.StatusCode != tt.status {
			t.Errorf("%s %s: %d, want %d", tt.req.Method, tail(tt.req.URL.Path, 20), resp.StatusCode, tt.status)
		}
		for _, want := range tt.want {
			if !strings.Contains(line, want) {
				t.Errorf("the log line for the %d lacks %q: %s", tt.status, want, line)
			}
		}
		if len(line) > 1000 {
			t.Errorf("the log line for the %d has %d bytes", tt.status, len(line))
		}
	}
	for range 500 {
		resp, _ := get(t, hc, base+"/nope", nil)
		if resp.StatusCode != 404 {
			t.Fatalf("got %d, want 404", resp.StatusCode)
		}
	}
	if n := strings.Count(logs.String(), "refused a request"); n > 61 {
		t.Errorf("%d log lines about refused requests, want a limited number", n)
	}
}

// Browsers can't reach a Unix socket, so its clients are not checked.
func TestUnixListenerSkipsBrowserChecks(t *testing.T) {
	f := newFakeUpstream(t)
	base, hc, _ := startProxy(t, f.URL, true)
	resp, _ := get(t, hc, base+"/llms.txt", map[string]string{"Origin": "http://example.com"})
	if resp.StatusCode != 200 {
		t.Errorf("/llms.txt with an Origin: %d, want 200", resp.StatusCode)
	}
	wantInert(t, "/llms.txt", resp)
	c, _, err := websocket.Dial(ctx(t), strings.Replace(base, "http", "ws", 1)+"/api/control", &websocket.DialOptions{
		HTTPClient: hc, HTTPHeader: http.Header{"Origin": {"http://example.com"}}, Subprotocols: []string{rex.ControlSubprotocol}})
	if err != nil {
		t.Fatalf("control with an Origin: %v", err)
	}
	c.CloseNow()
}

// A redirect from the upstream is neither followed nor handed to the client,
// which might follow it.
func TestUpstreamRedirectNotRelayed(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	defer target.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	base, hc, _ := startProxy(t, upstream.URL, false)
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, path := range []string{"/llms.txt", "/api/help", "/api/data"} {
		resp, _ := get(t, hc, base+path, nil)
		if resp.StatusCode != 502 {
			t.Errorf("%s: %d, want 502", path, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Errorf("%s: Location %q was relayed", path, loc)
		}
		wantInert(t, path, resp)
	}
	wsBase := strings.Replace(base, "http", "ws", 1)
	for path, protocol := range map[string]string{"/api/control": rex.ControlSubprotocol, "/api/data": "rex.data.terminal.v1"} {
		c, resp, err := websocket.Dial(ctx(t), wsBase+path, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{protocol}})
		if err == nil {
			c.CloseNow()
			t.Errorf("%s: the handshake followed a redirect", path)
		} else if resp == nil || resp.StatusCode != 502 {
			t.Errorf("%s: %v, want 502", path, err)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target got %d requests, want none", n)
	}
}

// Stopping prexy must end the connections it relays, on both sides, while
// the process lives on: they are hijacked, so closing the HTTP server alone
// leaves them open.
func TestStopEndsRelayedConnections(t *testing.T) {
	for _, unix := range []bool{false, true} {
		f := newFakeUpstream(t)
		base, hc, stop := startProxy(t, f.URL, unix)
		wsBase := strings.Replace(base, "http", "ws", 1)
		clientEnded := make(chan error, 2)
		for path, protocol := range map[string]string{"/api/control": rex.ControlSubprotocol, "/api/data": "rex.data.terminal.v1"} {
			c, _, err := websocket.Dial(ctx(t), wsBase+path, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{protocol}})
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			defer c.CloseNow()
			go func() {
				_, _, err := c.Read(context.Background())
				clientEnded <- fmt.Errorf("%s: %w", path, err)
			}()
		}
		// Both relays are up once the upstream has accepted both.
		for deadline := time.Now().Add(5 * time.Second); len(f.requests()) < 2; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the upstream saw %v", f.requests())
			}
		}
		select {
		case err := <-clientEnded:
			t.Fatalf("a connection ended before the stop: %v", err)
		case err := <-f.ended:
			t.Fatalf("an upstream connection ended before the stop: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if took := stop(); took > 2*time.Second {
			t.Errorf("Run took %v to return", took)
		}
		for i := 0; i < 2; i++ {
			for side, ch := range map[string]chan error{"client": clientEnded, "upstream": f.ended} {
				select {
				case err := <-ch:
					// A dropped connection, not a close frame: the upstream
					// keeps the client for a reconnect.
					if code := websocket.CloseStatus(err); code != -1 {
						t.Errorf("%s side got close status %d, want a dropped connection", side, code)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("a %s connection is still open after the stop (unix=%v)", side, unix)
				}
			}
		}
	}
}
