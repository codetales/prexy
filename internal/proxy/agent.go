package proxy

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/rex"
)

// agentSupervisor keeps this computer's SSH agent forwarded into every
// session of one upstream. It watches the upstream's sessions over a
// connection of its own and runs one `rex forward ssh-agent` per session,
// through prexy's own listener, so the forward passes the same checks as one
// started by hand. Rex's CLI does the forwarding itself.
type agentSupervisor struct {
	up       *upstream
	rexBin   string // the rex CLI
	endpoint string // prexy's listener for this upstream, as rex -S takes it
	socket   string // agent to forward; empty means SSH_AUTH_SOCK
	log      *slog.Logger

	mu    sync.Mutex
	procs map[string]context.CancelFunc // session ID -> stop its forwarder
	wg    sync.WaitGroup
}

func newAgentSupervisor(u *upstream, network, addr string) (*agentSupervisor, error) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		return nil, err
	}
	ep := "unix://" + addr
	if network == "tcp" {
		ep = "http://" + addr
	}
	return &agentSupervisor{
		up: u, rexBin: bin, endpoint: ep, socket: config.ExpandHome(u.cfg.SSHAgentSocket),
		log: u.log.With("upstream", u.cfg.Name), procs: map[string]context.CancelFunc{},
	}, nil
}

// run watches sessions until ctx ends, then stops every forwarder and waits
// for them, so their tunnels close cleanly.
func (s *agentSupervisor) run(ctx context.Context) {
	defer func() {
		s.mu.Lock()
		for _, stop := range s.procs {
			stop()
		}
		s.mu.Unlock()
		s.wg.Wait()
	}()
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := s.watch(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		s.log.Warn("SSH agent forwarding: lost the session watch; retrying", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// watch follows the upstream's sessions over one control connection.
func (s *agentSupervisor) watch(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, err := s.up.srv.DialControl(dctx, false)
	if err != nil {
		cancel()
		return err
	}
	c, err := rex.Handshake(dctx, conn, rex.Hello{
		APIRevision: rex.APIRevision, APIMinRevision: rex.APIRevision,
		Client: &rex.ClientInfo{Kind: "other", Name: "prexy-agent-watch"},
	})
	cancel()
	if err != nil {
		conn.CloseNow()
		return err
	}
	defer c.Close()
	res, err := c.Call(ctx, "session.attach_all", map[string]string{"event_scope": "session"})
	if err != nil {
		return err
	}
	var list struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
		} `json:"sessions"`
	}
	json.Unmarshal(res, &list)
	live := map[string]bool{}
	for _, sess := range list.Sessions {
		live[sess.SessionID] = true
		s.ensure(ctx, sess.SessionID)
	}
	s.mu.Lock()
	for id, stop := range s.procs {
		if !live[id] {
			stop()
		}
	}
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return nil
		case m, ok := <-c.Events:
			if !ok {
				return errConnClosed
			}
			var ev struct {
				Type    string `json:"type"`
				Payload struct {
					SessionID string `json:"session_id"`
					Session   struct {
						SessionID string `json:"session_id"`
					} `json:"session"`
				} `json:"payload"`
			}
			json.Unmarshal(m.Payload, &ev)
			switch ev.Type {
			case "session_created":
				s.ensure(ctx, ev.Payload.Session.SessionID)
			case "session_destroyed":
				s.stop(ev.Payload.SessionID)
			}
		}
	}
}

type connClosedError struct{}

func (connClosedError) Error() string { return "connection closed" }

var errConnClosed error = connClosedError{}

func (s *agentSupervisor) ensure(ctx context.Context, sessionID string) {
	if checkID(sessionID, "session") != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.procs[sessionID]; ok {
		return
	}
	fctx, stop := context.WithCancel(ctx)
	s.procs[sessionID] = stop
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.forward(fctx, sessionID)
	}()
}

func (s *agentSupervisor) stop(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stop, ok := s.procs[sessionID]; ok {
		stop()
		delete(s.procs, sessionID)
	}
}

// forward keeps one `rex forward ssh-agent` running for a session, restarting
// it with a growing delay, until ctx ends.
func (s *agentSupervisor) forward(ctx context.Context, sessionID string) {
	args := []string{"--autostart=false", "-S", s.endpoint, "forward", "ssh-agent", "-s", sessionID}
	if s.socket != "" {
		args = append(args, "--agent", s.socket)
	}
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, s.rexBin, args...)
		cmd.Env = os.Environ()
		var out strings.Builder
		lw := &limitWriter{w: &out, n: 2048}
		cmd.Stdout, cmd.Stderr = lw, lw
		// Stop it gently, so it closes its tunnel and terminals fall back to
		// the host's own agent.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		start := time.Now()
		s.log.Info("SSH agent forwarding: starting", "session", sessionID)
		err := cmd.Run()
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		s.log.Warn("SSH agent forwarding: forwarder exited; restarting", "session", sessionID, "err", err, "output", strings.TrimSpace(out.String()), "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// limitWriter keeps the first n bytes written to it.
type limitWriter struct {
	mu sync.Mutex
	w  *strings.Builder
	n  int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
