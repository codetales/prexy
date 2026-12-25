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
	// reach, so the Host and Origin checks for TCP don't apply.
	unix bool
}

// Proxy serves every configured upstream.
type Proxy struct {
	ups []*upstream
	log *slog.Logger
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
	p := &Proxy{log: log}
	for _, u := range cfgs {
		p.ups = append(p.ups, newUpstream(u, servers[u.Name], auth, log))
	}
	return p
}

func newUpstream(cfg *config.Upstream, srv *rex.Server, auth *Authorizer, log *slog.Logger) *upstream {
	base := srv.BaseURL
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(base)
			pr.Out.Host = base.Host
		},
		Transport:     srv.Transport,
		FlushInterval: -1, // data streams are relayed as raw bytes, without buffering
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	return &upstream{cfg: cfg, srv: srv, auth: auth, log: log, rp: rp}
}

// Run listens on every upstream's address until ctx ends. Unix sockets are
// removed when it returns.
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
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Close() // closes the listeners; control relays end with their connections
		}()
	}
	wg.Wait()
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

// passPaths are the HTTP paths, besides /api/control, passed to the upstream.
var passPaths = map[string]bool{
	"/api/data":  true, // terminal and byte streams, relayed as raw bytes
	"/api/help":  true,
	"/llms.txt":  true,
	"/llms.html": true,
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !u.unix && !loopbackHost(r.Host) {
		// Guards against DNS rebinding from a web page in a local browser.
		http.Error(w, `{"error":"prexy: unexpected Host"}`, http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	switch {
	case r.URL.Path == "/api/control":
		u.serveControl(w, r)
	case passPaths[r.URL.Path]:
		if !u.unix && r.Header.Get("Origin") != "" {
			http.Error(w, `{"error":"prexy: browser requests are not relayed"}`, http.StatusForbidden)
			return
		}
		u.rp.ServeHTTP(w, r)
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
		u.log.Warn("could not reach upstream", "upstream", u.cfg.Name, "err", err)
		http.Error(w, `{"error":"prexy: upstream unreachable"}`, http.StatusBadGateway)
		return
	}
	client, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:         []string{rex.ControlSubprotocol},
		CompressionMode:      websocket.CompressionNoContextTakeover,
		CompressionThreshold: 512,
		InsecureSkipVerify:   u.unix, // the Origin check guards TCP listeners against browsers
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
	// Relays outlive the request context: http.Server.Close ends them by
	// closing the connections.
	rl.run(context.WithoutCancel(r.Context()))
}
