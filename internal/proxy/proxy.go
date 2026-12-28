// Package proxy relays the native Rex client's connections to untrusted Rex
// servers and authorizes the client actions those servers ask for.
package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/rex"
)

// upstream is one configured Rex server and its listener.
type upstream struct {
	cfg  *config.Upstream
	srv  *rex.Server
	auth *Authorizer
	log  *slog.Logger
	rp   *httputil.ReverseProxy
	// agentBlocks are the SSH agent tunnels each client created through Prexy.
	agentBlocks agentBlocks
	// unix is set when the listener is a Unix socket, which browsers can't
	// reach, so the Host and browser checks for TCP don't apply.
	unix bool
	// life tracks the requests in flight, to end them when the proxy stops.
	life *lifecycle
	// dropLog and allowLog limit the log lines the upstream can cause on
	// its control connections: for what Prexy dropped or refused, and for
	// what it allowed.
	dropLog, allowLog logLimiter
	// edgeLog limits the log lines about HTTP requests, before there is a
	// control connection: requests Prexy refused and requests the upstream
	// failed. Local programs decide how many requests there are, and the
	// upstream how many of them fail.
	edgeLog logLimiter
}

// Proxy serves every configured upstream.
type Proxy struct {
	ups  []*upstream
	log  *slog.Logger
	life *lifecycle
}

// stopTimeout bounds how long Run waits for connections to end once stopped.
const stopTimeout = 5 * time.Second

// lifecycle ends the proxy's connections when it stops. Control and data
// connections are hijacked from the HTTP server, so closing the server
// doesn't reach them: they run under ctx instead, and are counted so that
// stopping can wait for them.
type lifecycle struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	stopped bool
	active  sync.WaitGroup
}

func newLifecycle() *lifecycle {
	l := &lifecycle{}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	return l
}

// enter counts a request in. It reports false once the proxy has stopped.
func (l *lifecycle) enter() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return false
	}
	l.active.Add(1)
	return true
}

func (l *lifecycle) leave() { l.active.Done() }

// stop refuses new requests and cancels ctx, which ends the ones in flight.
func (l *lifecycle) stop() {
	l.mu.Lock()
	l.stopped = true
	l.mu.Unlock()
	l.cancel()
}

// wait reports whether every request ended within d.
func (l *lifecycle) wait(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		l.active.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// New builds a Proxy. version is reported to upstreams by Prexy's own connections.
func New(cfg *config.Config, log *slog.Logger, version string) *Proxy {
	servers := map[string]*rex.Server{}
	var cfgs []*config.Upstream
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		ep, _ := u.Target() // validated by config.Load
		servers[u.Name] = rex.NewServer(ep)
		// What runs is not in the configuration for an SSH host or a
		// sandbox, so the log says it.
		servers[u.Name].OnResolve(func(argv []string) {
			log.Info("found the server's socket", "upstream", u.Name, "command", argv)
		})
		cfgs = append(cfgs, u)
	}
	auth := NewAuthorizer(&serverInspector{servers: servers, version: version})
	p := &Proxy{log: log, life: newLifecycle()}
	for _, u := range cfgs {
		p.ups = append(p.ups, newUpstream(u, servers[u.Name], auth, log, p.life))
	}
	return p
}

func newUpstream(cfg *config.Upstream, srv *rex.Server, auth *Authorizer, log *slog.Logger, life *lifecycle) *upstream {
	base := srv.BaseURL
	u := &upstream{cfg: cfg, srv: srv, auth: auth, log: log, life: life}
	u.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(base)
			pr.Out.Host = base.Host
			// Native clients send no cookies. A browser would send those of
			// every other service on this loopback address.
			pr.Out.Header.Del("Cookie")
			// The transport asks for gzip itself and decodes it, so that
			// responses are relayed without a Content-Encoding.
			pr.Out.Header.Del("Accept-Encoding")
		},
		Transport:      srv.Transport,
		FlushInterval:  -1, // data streams are relayed as raw bytes, without buffering
		ModifyResponse: filterResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			u.edgeLog.log(log.Warn, "upstream request failed", "upstream", cfg.Name, "path", r.URL.Path, "err", err)
			http.Error(w, `{"error":"Prexy: bad gateway"}`, http.StatusBadGateway)
		},
	}
	return u
}

// reaches returns the command that reaches the upstream, if one does: the
// configured one, or the one Prexy built for an SSH host or a sandbox,
// which is followed by the bridge to the server's socket.
func (u *upstream) reaches() []string {
	ep, _ := u.cfg.Target()
	return ep.Command
}

// Run listens on every upstream's address until ctx ends or a listener
// fails. It then drops every client and upstream connection and waits, up to
// stopTimeout, for them to end. Unix sockets are removed when it returns. It
// returns the error of a listener that failed, so that the process exits
// with an error and its supervisor starts it again. A Proxy runs once.
func (p *Proxy) Run(ctx context.Context) error {
	// Every listener is opened before any is served, as listen requires.
	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}
	for _, u := range p.ups {
		network, addr, err := config.ParseListen(u.cfg.Listen)
		if err != nil {
			closeAll()
			return err
		}
		ln, err := listen(network, addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
		}
		listeners = append(listeners, ln)
		u.unix = network == "unix"
		p.log.Info("listening", "upstream", u.cfg.Name, "listen", network+":"+ln.Addr().String(), "endpoint", u.cfg.Endpoint, "command", u.reaches(), "permissions", u.cfg.Permissions)
		if !u.unix {
			p.log.Warn("a TCP listener accepts every local user and process; a Unix socket accepts only this user", "upstream", u.cfg.Name)
		} else if open := sharedDir(filepath.Dir(addr)); open != "" {
			p.log.Warn("the directory of the Unix socket can be written by other users, who could put a socket of their own in its place; use a directory only you can write", "upstream", u.cfg.Name, "directory", filepath.Dir(addr), "mode", open)
		}
	}
	return p.serve(ctx, listeners)
}

// serve serves each upstream on its listener, in the order of p.ups, and
// closes the listeners when it returns; see Run.
func (p *Proxy) serve(ctx context.Context, listeners []net.Listener) error {
	var servers []*http.Server
	errc := make(chan error, len(p.ups))
	for i, u := range p.ups {
		s := &http.Server{Handler: u, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, s)
		go func() { errc <- fmt.Errorf("upstream %q: %w", u.cfg.Name, s.Serve(listeners[i])) }()
	}
	// Local forwarders connect through these listeners. Stop them before
	// closing the listeners so they can clean up their tunnels.
	forwardCtx, stopForwarders := context.WithCancel(context.Background())
	var forwarders sync.WaitGroup
	for i, u := range p.ups {
		network, addr := listeners[i].Addr().Network(), listeners[i].Addr().String()
		u.startLocalForwards(forwardCtx, &forwarders, rexEndpoint(network, addr))
		if !u.cfg.Allows("ssh-agent") {
			continue
		}
		sup, err := newAgentSupervisor(u, network, addr)
		if err != nil {
			p.log.Error("SSH agent forwarding needs the rex CLI on PATH", "upstream", u.cfg.Name, "err", err)
			continue
		}
		forwarders.Add(1)
		go func() {
			defer forwarders.Done()
			sup.run(forwardCtx)
		}()
	}
	// A listener that stops accepting while Prexy runs has failed: its
	// upstream can't be reached through Prexy any more. Everything is shut
	// down as on a stop, and the error is returned.
	var failed error
	select {
	case <-ctx.Done():
	case err := <-errc:
		failed = fmt.Errorf("listener failed: %w", err)
		p.log.Error("a listener failed; stopping", "err", err)
	}
	stopForwarders()
	forwarders.Wait()
	// Control and data connections are dropped, not closed with a close
	// frame, on both sides: the upstream then keeps the client's state for a
	// reconnect, and the client sees a lost connection, as it does when Prexy
	// crashes, and reconnects once Prexy is back.
	p.life.stop()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Close() // closes the listeners and plain requests, not hijacked connections
		}()
	}
	wg.Wait()
	if !p.life.wait(stopTimeout) {
		p.log.Warn("connections were still open when Prexy stopped")
	}
	for _, ln := range listeners {
		ln.Close()
	}
	return failed
}

// Handler returns the HTTP handler of the named upstream, for tests.
func (p *Proxy) Handler(name string) http.Handler {
	for _, u := range p.ups {
		if u.cfg.Name == name {
			return u
		}
	}
	return nil
}

// passTypes are the HTTP paths, besides /api/control, passed to the upstream,
// and the Content-Type Prexy gives their responses, whatever the upstream
// says. /llms.html is not passed: it would be upstream HTML under Prexy's
// origin, and neither the rex CLI nor the control protocol needs it.
var passTypes = map[string]string{
	"/api/data": "application/json", // terminal and byte streams, relayed as raw bytes; JSON on errors
	"/api/help": "application/json", // read by `rex api`
	"/llms.txt": "text/plain; charset=utf-8",
}

// upgradeHeaders are the response headers relayed with a protocol switch.
var upgradeHeaders = []string{"Connection", "Upgrade", "Sec-Websocket-Accept", "Sec-Websocket-Protocol", "Sec-Websocket-Extensions"}

// setInert marks a response as inert for a browser: it is not sniffed into
// another type, runs and loads nothing, and can't be framed or embedded by
// other origins. On a TCP listener a browser navigation can reach Prexy's
// loopback origin without any header that tells it from a native client.
func setInert(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// filterResponse reduces an upstream response to what a native client needs.
// Every header is dropped except the length, or the handshake headers of a
// protocol switch, so the upstream can't set cookies or other state under
// Prexy's origin, and the Content-Type is Prexy's own. Redirects fail: the
// client might follow one to a destination the upstream chose.
func filterResponse(res *http.Response) error {
	path := res.Request.URL.Path
	keep := []string{"Content-Length"}
	switch {
	case res.StatusCode == http.StatusSwitchingProtocols:
		if path != "/api/data" {
			return fmt.Errorf("upstream switched protocols on %s", path)
		}
		keep = upgradeHeaders
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return fmt.Errorf("upstream answered %d, and redirects are not relayed", res.StatusCode)
	}
	h := http.Header{}
	for _, k := range keep {
		if v := res.Header.Values(k); len(v) > 0 {
			h[k] = v
		}
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		h.Set("Content-Type", passTypes[path])
	}
	res.Header = h
	res.Trailer = nil
	return nil
}

// relayWriter keeps what the reverse proxy writes outside filterResponse
// away from the client: informational responses such as 103 Early Hints, and
// trailers. It sets the inert headers last, because the reverse proxy clears
// the header map after an informational response.
type relayWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *relayWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *relayWriter) Header() http.Header {
	if w.wrote {
		return http.Header{} // trailers
	}
	return w.ResponseWriter.Header()
}

func (w *relayWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		return // a protocol switch is written to the hijacked connection, not here
	}
	if !w.wrote {
		setInert(w.ResponseWriter.Header())
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *relayWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// fromBrowser reports whether a request carries a header that only browsers
// send. The rex CLI and Go's WebSocket clients send none of them, on any
// path. Browsers send Origin with every WebSocket handshake and with
// cross-origin requests, and current ones send Sec-Fetch-* with every
// request to a loopback address, including a typed or linked navigation,
// which has no Origin. A header that is present but empty counts.
func fromBrowser(r *http.Request) (header string, ok bool) {
	for _, k := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
		if _, ok := r.Header[k]; ok {
			return k, true
		}
	}
	return "", false
}

// refuse answers a request Prexy does not serve, and logs why: a refusal
// that leaves no trace is hard to tell from a Prexy that isn't running. The
// requests come from local programs, which decide how many there are, so the
// lines are limited and what they quote of a request is cut short.
func (u *upstream) refuse(w http.ResponseWriter, r *http.Request, status int, body, reason string) {
	u.edgeLog.log(u.log.Warn, "refused a request", "upstream", u.cfg.Name, "status", status, "reason", reason,
		"method", truncate(r.Method, 16), "path", truncate(r.URL.Path, 128))
	http.Error(w, body, status)
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setInert(w.Header())
	if !u.life.enter() {
		http.Error(w, `{"error":"Prexy: stopping"}`, http.StatusServiceUnavailable)
		return
	}
	defer u.life.leave()
	if !u.unix && !loopbackHost(r.Host) {
		// Guards against DNS rebinding from a web page in a local browser.
		u.refuse(w, r, http.StatusForbidden, `{"error":"Prexy: unexpected Host"}`,
			"the Host header "+fmt.Sprintf("%q", truncate(r.Host, 128))+" is not a loopback address")
		return
	}
	if header, ok := fromBrowser(r); !u.unix && ok {
		// Refused on every path, same-origin included, before the upstream
		// is dialed. A browser that sends none of these headers can still
		// navigate to a document path; what it gets is inert, see setInert.
		u.refuse(w, r, http.StatusForbidden, `{"error":"Prexy: browser requests are not relayed"}`,
			"the request has the header "+header+", which only browsers send, and a TCP listener refuses browsers; if the Rex client sends it, listen on a Unix socket, which no browser can reach")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		u.refuse(w, r, http.StatusMethodNotAllowed, `{"error":"method not allowed"}`, "the method is neither GET nor HEAD")
		return
	}
	_, pass := passTypes[r.URL.Path]
	switch {
	case r.URL.Path == "/api/control":
		u.serveControl(w, r)
	case pass:
		// A data stream is hijacked and outlives the HTTP server, so it
		// also ends when the proxy stops.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		defer context.AfterFunc(u.life.ctx, cancel)()
		u.rp.ServeHTTP(&relayWriter{ResponseWriter: w}, r.WithContext(ctx))
	default:
		u.refuse(w, r, http.StatusNotFound, "404 page not found", "Prexy does not relay this path")
	}
}

func loopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// headerHas reports whether one of the comma-separated values of a header
// is token, in any case.
func headerHas(h http.Header, key, token string) bool {
	for _, line := range h.Values(key) {
		for _, v := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(v), token) {
				return true
			}
		}
	}
	return false
}

// controlUpgrade checks that a request to /api/control is a WebSocket
// handshake for the control protocol, as far as that can be told before the
// upstream is asked. It returns the status and the reason to refuse it with,
// or a zero status.
func controlUpgrade(r *http.Request) (status int, reason string) {
	switch {
	case r.Method != http.MethodGet || !headerHas(r.Header, "Connection", "Upgrade") || !headerHas(r.Header, "Upgrade", "websocket"):
		return http.StatusUpgradeRequired, "the request to /api/control is not a WebSocket handshake"
	case r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Key") == "":
		return http.StatusBadRequest, "the WebSocket handshake is not one of version 13 with a key"
	case !headerHas(r.Header, "Sec-WebSocket-Protocol", rex.ControlSubprotocol):
		return http.StatusBadRequest, "the WebSocket handshake does not offer the subprotocol " + rex.ControlSubprotocol
	}
	return 0, ""
}

func (u *upstream) serveControl(w http.ResponseWriter, r *http.Request) {
	// Only a handshake for the control protocol gets as far as the upstream:
	// a connection to it is a process for a command upstream, and on a TCP
	// listener any local program can send requests.
	if status, reason := controlUpgrade(r); status != 0 {
		if status == http.StatusUpgradeRequired {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
		}
		u.refuse(w, r, status, `{"error":"Prexy: /api/control takes WebSocket connections for `+rex.ControlSubprotocol+`"}`, reason)
		return
	}
	// Dial the server before answering, so a client sees an HTTP error if it is unreachable.
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	server, err := u.srv.DialControl(ctx, true)
	cancel()
	if err != nil {
		u.edgeLog.log(u.log.Warn, "could not reach upstream", "upstream", u.cfg.Name, "err", err)
		http.Error(w, `{"error":"Prexy: upstream unreachable"}`, http.StatusBadGateway)
		return
	}
	client, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:         []string{rex.ControlSubprotocol},
		CompressionMode:      websocket.CompressionNoContextTakeover,
		CompressionThreshold: 512,
		InsecureSkipVerify:   u.unix, // on TCP listeners ServeHTTP has refused any Origin already
	})
	if err != nil {
		server.CloseNow()
		return
	}
	client.SetReadLimit(rex.MaxMessageBytes)
	if client.Subprotocol() != rex.ControlSubprotocol {
		client.Close(websocket.StatusProtocolError, "protocol error")
		server.CloseNow()
		return
	}
	rl := &relay{up: u, client: client, server: server, log: u.log}
	// Relays outlive the request context, and end when the proxy stops:
	// canceling the context drops both connections.
	rl.run(u.life.ctx)
}
