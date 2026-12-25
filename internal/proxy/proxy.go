// Package proxy relays the native Rex client's connections to untrusted Rex
// servers and authorizes the client actions those servers ask for.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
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
	// agentBlocks are the SSH agent tunnels each client created through prexy.
	agentBlocks agentBlocks
	// unix is set when the listener is a Unix socket, which browsers can't
	// reach, so the Host and browser checks for TCP don't apply.
	unix bool
	// life tracks the requests in flight, to end them when the proxy stops.
	life *lifecycle
	// dropLog and allowLog limit the log lines the upstream can cause on
	// its control connections: for what prexy dropped or refused, and for
	// what it allowed.
	dropLog, allowLog logLimiter
	// edgeLog limits the log lines about HTTP requests, before there is a
	// control connection: requests prexy refused and requests the upstream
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

// New builds a Proxy. version is reported to upstreams by prexy's own connections.
func New(cfg *config.Config, log *slog.Logger, version string) *Proxy {
	servers := map[string]*rex.Server{}
	var cfgs []*config.Upstream
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		ep, _ := u.Target() // validated by config.Load
		servers[u.Name] = rex.NewServer(ep)
		cfgs = append(cfgs, u)
	}
	auth := NewAuthorizer(cfgs, &serverInspector{servers: servers, version: version})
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
			http.Error(w, `{"error":"prexy: bad gateway"}`, http.StatusBadGateway)
		},
	}
	return u
}

// Run listens on every upstream's address until ctx ends. It then drops
// every client and upstream connection and waits, up to stopTimeout, for them
// to end. Unix sockets are removed when it returns. A Proxy runs once.
func (p *Proxy) Run(ctx context.Context) error {
	var servers []*http.Server
	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}
	errc := make(chan error, len(p.ups))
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
		s := &http.Server{Handler: u, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, s)
		p.log.Info("listening", "upstream", u.cfg.Name, "listen", network+":"+ln.Addr().String(), "endpoint", u.cfg.Endpoint, "command", u.cfg.Command, "permissions", u.cfg.Permissions)
		if !u.unix {
			p.log.Warn("a TCP listener accepts every local user and process; a Unix socket accepts only this user", "upstream", u.cfg.Name)
		}
		go func() { errc <- s.Serve(ln) }()
	}
	// SSH agent forwarders connect through the listeners, so start them now
	// and stop them before the listeners close.
	agentCtx, stopAgents := context.WithCancel(context.Background())
	var agents sync.WaitGroup
	for _, u := range p.ups {
		if !u.cfg.Allows("ssh-agent") {
			continue
		}
		network, addr, _ := config.ParseListen(u.cfg.Listen)
		sup, err := newAgentSupervisor(u, network, addr)
		if err != nil {
			p.log.Error("SSH agent forwarding needs the rex CLI on PATH", "upstream", u.cfg.Name, "err", err)
			continue
		}
		agents.Add(1)
		go func() {
			defer agents.Done()
			sup.run(agentCtx)
		}()
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			p.log.Error("listener failed", "err", err)
		}
	}
	stopAgents()
	agents.Wait()
	// Control and data connections are dropped, not closed with a close
	// frame, on both sides: the upstream then keeps the client's state for a
	// reconnect, and the client sees a lost connection, as it does when prexy
	// crashes, and reconnects once prexy is back.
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
		p.log.Warn("connections were still open when prexy stopped")
	}
	closeAll()
	return nil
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
// and the Content-Type prexy gives their responses, whatever the upstream
// says. /llms.html is not passed: it would be upstream HTML under prexy's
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
// other origins. On a TCP listener a browser navigation can reach prexy's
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
// prexy's origin, and the Content-Type is prexy's own. Redirects fail: the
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
func fromBrowser(r *http.Request) bool {
	for _, k := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
		if _, ok := r.Header[k]; ok {
			return true
		}
	}
	return false
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setInert(w.Header())
	if !u.life.enter() {
		http.Error(w, `{"error":"prexy: stopping"}`, http.StatusServiceUnavailable)
		return
	}
	defer u.life.leave()
	if !u.unix && !loopbackHost(r.Host) {
		// Guards against DNS rebinding from a web page in a local browser.
		http.Error(w, `{"error":"prexy: unexpected Host"}`, http.StatusForbidden)
		return
	}
	if !u.unix && fromBrowser(r) {
		// Refused on every path, same-origin included, before the upstream
		// is dialed. A browser that sends none of these headers can still
		// navigate to a document path; what it gets is inert, see setInert.
		http.Error(w, `{"error":"prexy: browser requests are not relayed"}`, http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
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
		http.NotFound(w, r)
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

func (u *upstream) serveControl(w http.ResponseWriter, r *http.Request) {
	// Dial the server first, so a client sees an HTTP error if it is unreachable.
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	server, err := u.srv.DialControl(ctx, true)
	cancel()
	if err != nil {
		u.edgeLog.log(u.log.Warn, "could not reach upstream", "upstream", u.cfg.Name, "err", err)
		http.Error(w, `{"error":"prexy: upstream unreachable"}`, http.StatusBadGateway)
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
