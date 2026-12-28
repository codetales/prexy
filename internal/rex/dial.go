// Package rex holds the pieces of Rex's control protocol (API revision 31)
// that prexy needs: dialing a server, and a minimal control client.
package rex

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
)

// APIRevision is the control API revision prexy understands and pins.
const APIRevision = 31

// ControlSubprotocol is the WebSocket subprotocol of /api/control.
const ControlSubprotocol = "rex.control.v1"

// MaxMessageBytes bounds a single control message. Rex allows 1 MiB; leave headroom.
const MaxMessageBytes = 4 << 20

// Server is a dialable Rex server.
type Server struct {
	// BaseURL is the http(s) URL requests go to. For unix sockets the host is a placeholder.
	BaseURL *url.URL
	// Transport reaches the server, including over a unix socket.
	Transport *http.Transport
	// remote is set for a server reached on an SSH host or in a sandbox.
	remote *remote
}

// OnResolve has fn called with the command that carries a connection, each
// time prexy has asked a server on an SSH host or in a sandbox for its
// socket. It does nothing for other servers.
func (s *Server) OnResolve(fn func(argv []string)) {
	if s.remote != nil {
		s.remote.mu.Lock()
		s.remote.onResolve = fn
		s.remote.mu.Unlock()
	}
}

// NewServer builds a Server for a parsed endpoint.
func NewServer(ep config.Endpoint) *Server {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:               nil,
		DialContext:         d.DialContext,
		ForceAttemptHTTP2:   false,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
	}
	u := &url.URL{Scheme: ep.Scheme, Host: ep.Host}
	if ep.Scheme == "exec" {
		argv := ep.Command
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialCommand(ctx, argv)
		}
		u = &url.URL{Scheme: "http", Host: "rex"}
	}
	var r *remote
	if ep.Scheme == "remote" {
		r = &remote{via: ep.Command, rex: ep.Rex, socat: ep.Socat, path: ep.Path, fixed: ep.Path != "", privateDir: ep.PrivateDir}
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return r.dial(ctx)
		}
		u = &url.URL{Scheme: "http", Host: "rex"}
	}
	if ep.Scheme == "unix" {
		path := ep.Path
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", path)
		}
		u = &url.URL{Scheme: "http", Host: "rex"}
	}
	return &Server{BaseURL: u, Transport: t, remote: r}
}

// errRedirect refuses a redirect from the server.
var errRedirect = errors.New("rex: the server answered with a redirect, which is not followed")

// DialControl opens a control WebSocket to the server. compress selects
// permessage-deflate without context takeover. A redirect fails the dial: the
// server is untrusted, and following one would let it point this machine at
// another destination, such as a service only reachable from here.
func (s *Server) DialControl(ctx context.Context, compress bool) (*websocket.Conn, error) {
	u := *s.BaseURL
	u.Path = "/api/control"
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	mode := websocket.CompressionDisabled
	if compress {
		mode = websocket.CompressionNoContextTakeover
	}
	c, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport:     s.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
		},
		Subprotocols:         []string{ControlSubprotocol},
		CompressionMode:      mode,
		CompressionThreshold: 512, // never compress the hello, which can carry a secret
	})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(MaxMessageBytes)
	return c, nil
}
