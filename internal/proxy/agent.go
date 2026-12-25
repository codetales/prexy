package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// Limits on what a host can make this computer do for SSH agent forwarding.
// The host names the sessions, so without them it decides how many local
// processes prexy runs and how often it starts one.
const (
	// maxAgentForwardersPerHost caps the forwarders of one host. Each is a rex
	// process with a control connection through prexy, which for a command
	// upstream is one more process (such as ssh). 32 is far more sessions than
	// a person keeps open on one host.
	maxAgentForwardersPerHost = 32
	// maxAgentForwarders caps the forwarders of all hosts together. It is
	// twice the per-host cap, so a single host at its cap leaves room for the
	// others.
	maxAgentForwarders = 64
	// maxAgentWaiting caps the sessions remembered while no forwarder slot is
	// free. Sessions beyond it get no agent until the next snapshot.
	maxAgentWaiting = maxAgentForwardersPerHost
	// maxSnapshotSessions bounds a session snapshot. A larger one is refused
	// whole, like a malformed one; see decodeSessionList.
	maxSnapshotSessions = 1024
	// agentSpawnBurst and agentSpawnEvery bound how often one host's
	// supervisor starts a process: a full complement at once, such as at
	// startup or after a dropped connection, then one a second.
	agentSpawnBurst = maxAgentForwardersPerHost
	agentSpawnEvery = time.Second
	// agentRetryWaiting is how often waiting sessions are tried again.
	agentRetryWaiting = 5 * time.Second
	// agentWatchSetup bounds how long the session watch may take to connect
	// and get its first snapshot.
	agentWatchSetup = 20 * time.Second
	// agentLimitLogEvery is the least time between two warnings that a
	// forwarder limit was reached, so a flood of events can't flood the log.
	agentLimitLogEvery = time.Minute
)

// agentSlots holds one token per running forwarder of any host.
var agentSlots = make(chan struct{}, maxAgentForwarders)

// agentSupervisor keeps this computer's SSH agent forwarded into every
// session of one upstream. It watches the upstream's sessions over a
// connection of its own and runs one `rex forward ssh-agent` per session,
// through prexy's own listener, so the forward passes the same checks as one
// started by hand. Rex's CLI does the forwarding itself.
//
// The upstream is not trusted: the number of forwarders is capped per host
// and overall, process starts are rate-limited, and a snapshot or event that
// doesn't decode cleanly changes nothing and makes the supervisor watch anew.
type agentSupervisor struct {
	up       *upstream
	rexBin   string // the rex CLI
	endpoint string // prexy's listener for this upstream, as rex -S takes it
	socket   string // agent to forward; empty means SSH_AUTH_SOCK
	log      *slog.Logger

	// start runs one forwarder until it exits or ctx ends, and returns the
	// start of its output. Tests replace it.
	start  func(ctx context.Context, sessionID string) (string, error)
	slots  chan struct{} // one token per forwarder of this host
	global chan struct{} // one token per forwarder of any host
	spawns *spawnLimiter
	retry  time.Duration // how often waiting sessions are tried again
	setup  time.Duration // how long the watch may take to connect and get a snapshot

	mu       sync.Mutex
	procs    map[string]context.CancelFunc // session ID -> stop its forwarder
	waiting  map[string]bool               // sessions without a forwarder for lack of a slot
	full     bool                          // a limit was reached and sessions may still be waiting
	lastFull time.Time                     // when reaching a limit was last logged
	wg       sync.WaitGroup

	// procLog limits the lines about forwarders starting and exiting. The
	// upstream decides how often they do, up to the spawn limiter's one a
	// second, which is ten times what a log limiter lets through.
	procLog logLimiter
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
	s := &agentSupervisor{
		up: u, rexBin: bin, endpoint: ep, socket: config.ExpandHome(u.cfg.SSHAgentSocket),
		log:   u.log.With("upstream", u.cfg.Name),
		slots: make(chan struct{}, maxAgentForwardersPerHost), global: agentSlots,
		spawns: newSpawnLimiter(agentSpawnBurst, agentSpawnEvery), retry: agentRetryWaiting, setup: agentWatchSetup,
		procs: map[string]context.CancelFunc{}, waiting: map[string]bool{},
	}
	s.start = s.rexForward
	return s, nil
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
		// Not limited further: the delay grows to a minute and starts over
		// only after a watch that lasted one, so an upstream that keeps
		// ending the watch causes about one line a minute.
		s.log.Warn("SSH agent forwarding: lost the session watch; retrying", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// watch follows the upstream's sessions over one control connection. It
// returns an error, leaving the running forwarders alone, when the connection
// ends or the upstream sends a snapshot or session event that isn't valid;
// run then watches again after a delay.
func (s *agentSupervisor) watch(ctx context.Context) error {
	// The time covers the connection, the handshake and the snapshot.
	dctx, cancel := context.WithTimeout(ctx, s.setup)
	defer cancel()
	conn, err := s.up.srv.DialControl(dctx, false)
	if err != nil {
		return err
	}
	conn.SetReadLimit(maxOwnMessageBytes)
	c, err := rex.Handshake(dctx, conn, rex.Hello{
		APIRevision: rex.APIRevision, APIMinRevision: rex.APIRevision,
		Client: &rex.ClientInfo{Kind: "other", Name: "prexy-agent-watch"},
	})
	if err != nil {
		conn.CloseNow()
		return err
	}
	// After input that isn't valid the upstream gets no goodbye. Either way
	// closing stops the client's reader, so nothing of the connection stays
	// behind, and never waits for the upstream.
	invalid := false
	defer func() {
		if invalid {
			c.CloseNow()
		} else {
			c.Close()
		}
	}()
	res, err := c.Call(dctx, "session.attach_all", map[string]string{"event_scope": "session"})
	if err != nil {
		invalid = true
		return err
	}
	sessions, err := decodeSessionList(res)
	if err != nil {
		invalid = true
		return fmt.Errorf("invalid session snapshot: %w", err)
	}
	s.reconcile(ctx, sessions)
	retry := time.NewTicker(s.retry)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-retry.C:
			s.startWaiting(ctx)
		case m, ok := <-c.Events:
			if !ok {
				// The connection ended, or the upstream sent a message
				// that isn't one; the client stops reading at either.
				invalid = true
				return errConnClosed
			}
			// An event that doesn't decode may have been a session coming or
			// going, so the inventory is no longer known. Only a new snapshot
			// brings it back: give up this connection instead of guessing.
			// The retry delay bounds what that costs.
			typ, id, err := decodeSessionEvent(m.Payload)
			if err != nil {
				invalid = true
				return fmt.Errorf("invalid session event: %w", err)
			}
			switch typ {
			case "session_created":
				s.ensure(ctx, id)
			case "session_destroyed":
				s.stop(id)
			}
		}
	}
}

type connClosedError struct{}

func (connClosedError) Error() string { return "connection closed" }

var errConnClosed error = connClosedError{}

// decodeUpstream decodes JSON sent by the upstream, strictly: see
// decodeMessage. Every decode in this file goes through it or through
// decodeSessionList.
func decodeUpstream(data []byte, v any) error {
	return decodeMessage(data, v)
}

// decodeSessionEvent returns the type of an event and, for session_created
// and session_destroyed, the session it is about. Other types are not
// examined further.
func decodeSessionEvent(payload json.RawMessage) (typ, sessionID string, err error) {
	var ev struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := decodeUpstream(payload, &ev); err != nil {
		return "", "", err
	}
	switch ev.Type {
	case "":
		return "", "", errors.New("no type")
	case "session_created":
		var p struct {
			Session struct {
				SessionID string `json:"session_id"`
			} `json:"session"`
		}
		if err = decodeUpstream(ev.Payload, &p); err == nil {
			sessionID = p.Session.SessionID
		}
	case "session_destroyed":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err = decodeUpstream(ev.Payload, &p); err == nil {
			sessionID = p.SessionID
		}
	default:
		return ev.Type, "", nil
	}
	if err == nil {
		err = checkID(sessionID, "session")
	}
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", ev.Type, err)
	}
	return ev.Type, sessionID, nil
}

// reconcile makes the forwarders match a snapshot: those of sessions no
// longer listed stop, and listed sessions get one, in the snapshot's order,
// as far as the limits allow.
func (s *agentSupervisor) reconcile(ctx context.Context, sessions []string) {
	live := make(map[string]bool, len(sessions))
	for _, id := range sessions {
		live[id] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, stop := range s.procs {
		if !live[id] {
			stop()
			delete(s.procs, id)
		}
	}
	clear(s.waiting)
	s.full = false
	for _, id := range sessions {
		s.ensureLocked(ctx, id)
	}
}

func (s *agentSupervisor) ensure(ctx context.Context, sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLocked(ctx, sessionID)
}

// ensureLocked starts a forwarder for a session that has none and reports
// whether the session now has one. Without a free slot the session waits, if
// there is room to remember it. Slots, not s.procs, count forwarders: a
// stopped one keeps its slot until its process is gone.
func (s *agentSupervisor) ensureLocked(ctx context.Context, sessionID string) bool {
	if checkID(sessionID, "session") != nil {
		return false
	}
	if _, ok := s.procs[sessionID]; ok {
		return true
	}
	if limit := s.acquire(); limit != "" {
		if len(s.waiting) < maxAgentWaiting {
			s.waiting[sessionID] = true
		}
		// Once per episode, and no more often than agentLimitLogEvery: the
		// upstream decides how often a limit is reached.
		if !s.full && time.Since(s.lastFull) >= agentLimitLogEvery {
			s.lastFull = time.Now()
			s.log.Warn("SSH agent forwarding: forwarder limit reached; further sessions get no agent until forwarders stop", "limit", limit)
		}
		s.full = true
		return false
	}
	delete(s.waiting, sessionID)
	fctx, stop := context.WithCancel(ctx)
	s.procs[sessionID] = stop
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.release()
		s.forward(fctx, sessionID)
	}()
	return true
}

// acquire takes a forwarder slot, or names the limit that leaves none.
func (s *agentSupervisor) acquire() (limit string) {
	select {
	case s.slots <- struct{}{}:
	default:
		return "per host"
	}
	select {
	case s.global <- struct{}{}:
		return ""
	default:
		<-s.slots
		return "all hosts"
	}
}

func (s *agentSupervisor) release() {
	<-s.global
	<-s.slots
}

// startWaiting gives waiting sessions the slots that have come free.
func (s *agentSupervisor) startWaiting(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.waiting {
		if !s.ensureLocked(ctx, id) {
			return
		}
	}
	s.full = false
}

func (s *agentSupervisor) stop(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.waiting, sessionID)
	if stop, ok := s.procs[sessionID]; ok {
		stop()
		delete(s.procs, sessionID)
	}
}

// forward keeps one forwarder running for a session, restarting it with a
// growing delay, until ctx ends. Every start waits its turn at the spawn
// limiter, so sessions that come and go quickly start no processes at all.
func (s *agentSupervisor) forward(ctx context.Context, sessionID string) {
	backoff := 2 * time.Second
	for s.spawns.wait(ctx) == nil {
		start := time.Now()
		s.procLog.log(s.log.Info, "SSH agent forwarding: starting", "session", sessionID)
		out, err := s.start(ctx, sessionID)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		s.procLog.log(s.log.Warn, "SSH agent forwarding: forwarder exited; restarting", "session", sessionID, "err", err, "output", out, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// rexForward runs `rex forward ssh-agent` for a session until it exits or ctx
// ends.
func (s *agentSupervisor) rexForward(ctx context.Context, sessionID string) (string, error) {
	args := []string{"--autostart=false", "-S", s.endpoint, "forward", "ssh-agent", "-s", sessionID}
	if s.socket != "" {
		args = append(args, "--agent", s.socket)
	}
	cmd := exec.CommandContext(ctx, s.rexBin, args...)
	cmd.Env = os.Environ()
	var out strings.Builder
	lw := &limitWriter{w: &out, n: 2048}
	cmd.Stdout, cmd.Stderr = lw, lw
	// Stop it gently, so it closes its tunnel and terminals fall back to
	// the host's own agent.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// spawnLimiter is a token bucket for process starts: burst at once, then one
// every interval.
type spawnLimiter struct {
	mu     sync.Mutex
	tokens int
	burst  int
	every  time.Duration
	last   time.Time // when tokens was last brought up to date
}

func newSpawnLimiter(burst int, every time.Duration) *spawnLimiter {
	return &spawnLimiter{tokens: burst, burst: burst, every: every, last: time.Now()}
}

// wait takes a token, waiting for one if need be, or returns ctx's error.
func (l *spawnLimiter) wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		if n := int(now.Sub(l.last) / l.every); l.tokens+n >= l.burst {
			l.tokens, l.last = l.burst, now
		} else {
			l.tokens, l.last = l.tokens+n, l.last.Add(time.Duration(n)*l.every)
		}
		if l.tokens > 0 {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		next := l.last.Add(l.every).Sub(now)
		l.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(next):
		}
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
