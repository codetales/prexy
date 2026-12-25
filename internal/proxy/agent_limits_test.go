package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/rex"
)

func testSession(i int) string { return fmt.Sprintf("session:%08d", i) }

func testSessions(from, to int) []string {
	var ids []string
	for i := from; i < to; i++ {
		ids = append(ids, testSession(i))
	}
	return ids
}

func (s *syncBuffer) count(sub string) int {
	return strings.Count(s.String(), sub)
}

// fakeForwarders stands in for the rex processes of a supervisor.
type fakeForwarders struct {
	running, peak, started atomic.Int32
}

func (f *fakeForwarders) start(ctx context.Context, _ string) (string, error) {
	f.started.Add(1)
	n := f.running.Add(1)
	for p := f.peak.Load(); n > p && !f.peak.CompareAndSwap(p, n); p = f.peak.Load() {
	}
	<-ctx.Done()
	f.running.Add(-1)
	return "", ctx.Err()
}

// testSupervisor is a supervisor with the real limits whose forwarders are
// fakes. It stops them when the test ends.
func testSupervisor(t *testing.T, srv *rex.Server, global chan struct{}) (*agentSupervisor, *fakeForwarders, *syncBuffer, context.Context) {
	t.Helper()
	logs := &syncBuffer{}
	f := &fakeForwarders{}
	s := &agentSupervisor{
		up: &upstream{srv: srv}, log: slog.New(slog.NewTextHandler(logs, nil)), start: f.start,
		slots: make(chan struct{}, maxAgentForwardersPerHost), global: global,
		spawns: newSpawnLimiter(agentSpawnBurst, agentSpawnEvery), retry: 5 * time.Millisecond, setup: 5 * time.Second,
		procs: map[string]context.CancelFunc{}, waiting: map[string]bool{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		s.wg.Wait()
		if len(s.slots) != 0 {
			t.Errorf("%d forwarder slots still taken after every forwarder stopped", len(s.slots))
		}
	})
	return s, f, logs, ctx
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

const limitWarning = "forwarder limit reached"

func TestAgentForwardersCappedPerHost(t *testing.T) {
	s, f, logs, ctx := testSupervisor(t, nil, make(chan struct{}, maxAgentForwarders))
	s.reconcile(ctx, testSessions(0, 100))
	eventually(t, "the forwarders to start", func() bool { return f.running.Load() == maxAgentForwardersPerHost })
	for i := 100; i < 200; i++ {
		s.ensure(ctx, testSession(i))
	}
	time.Sleep(20 * time.Millisecond)
	if n := f.started.Load(); n != maxAgentForwardersPerHost {
		t.Fatalf("started %d forwarders for 200 sessions, want %d", n, maxAgentForwardersPerHost)
	}
	s.mu.Lock()
	procs, waiting := len(s.procs), len(s.waiting)
	s.mu.Unlock()
	if procs != maxAgentForwardersPerHost || waiting != maxAgentWaiting {
		t.Fatalf("%d forwarders and %d waiting sessions, want %d and %d", procs, waiting, maxAgentForwardersPerHost, maxAgentWaiting)
	}
	if n := logs.count(limitWarning); n != 1 {
		t.Fatalf("warned %d times about the limit, want once", n)
	}

	if p := f.peak.Load(); p > maxAgentForwardersPerHost {
		t.Fatalf("%d forwarders ran at once, limit %d", p, maxAgentForwardersPerHost)
	}

	// A host that goes over the limit again and again is not logged each time.
	for i := 200; i < 300; i++ {
		s.reconcile(ctx, testSessions(0, maxAgentForwardersPerHost))
		s.startWaiting(ctx) // nothing waits: the episode is over
		s.ensure(ctx, testSession(i))
	}
	if n := logs.count(limitWarning); n != 1 {
		t.Fatalf("warned %d times about the limit over 100 episodes, want once", n)
	}
}

// A session that ends hands its slot to a waiting one, without a new
// snapshot. The snapshot's first sessions are the ones that run.
func TestAgentWatchStartsWaitingSessions(t *testing.T) {
	const n = maxAgentForwardersPerHost
	srv := fakeWatchUpstream(t, snapshotOf(testSessions(0, n+2)), []string{destroyed(testSession(0)), destroyed(testSession(n))}, false)
	s, f, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
	s.spawns = newSpawnLimiter(agentSpawnBurst, time.Millisecond)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.watch(ctx) }()
	want := strings.Join(append(testSessions(1, n), testSession(n+1)), ",")
	eventually(t, "the waiting session to start", func() bool { return s.running() == want && f.running.Load() == n })
	s.mu.Lock()
	waiting, full := len(s.waiting), s.full
	s.mu.Unlock()
	if waiting != 0 || full {
		t.Fatalf("%d sessions still waiting, limit episode open = %v", waiting, full)
	}
	if p := f.peak.Load(); p > n {
		t.Fatalf("%d forwarders ran at once, limit %d", p, n)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("watch: %v", err)
	}
}

func TestAgentForwardersCappedAcrossHosts(t *testing.T) {
	global := make(chan struct{}, maxAgentForwarders)
	var total atomic.Int32
	var fakes []*fakeForwarders
	for range 4 {
		s, f, _, ctx := testSupervisor(t, nil, global)
		s.reconcile(ctx, testSessions(0, 100))
		fakes = append(fakes, f)
	}
	eventually(t, "the forwarders to start", func() bool {
		total.Store(0)
		for _, f := range fakes {
			total.Add(f.running.Load())
		}
		return total.Load() == maxAgentForwarders
	})
	time.Sleep(20 * time.Millisecond)
	var started int32
	for i, f := range fakes {
		if p := f.peak.Load(); p > maxAgentForwardersPerHost {
			t.Errorf("host %d ran %d forwarders at once, limit %d", i, p, maxAgentForwardersPerHost)
		}
		started += f.started.Load()
	}
	if started != maxAgentForwarders {
		t.Fatalf("started %d forwarders over four hosts, want %d", started, maxAgentForwarders)
	}
}

// Sessions that come and go faster than processes may start cost no
// processes, and no more goroutines than there are slots.
func TestAgentSessionChurnStartsFewProcesses(t *testing.T) {
	s, f, logs, ctx := testSupervisor(t, nil, make(chan struct{}, maxAgentForwarders))
	start := time.Now()
	for i := range 20000 {
		// Each session lasts long enough for its forwarder to get going.
		s.ensure(ctx, testSession(i))
		s.stop(testSession(i - 8))
		runtime.Gosched()
	}
	// Waiting for a token, not running: the burst is spent.
	s.ensure(ctx, testSession(-1))
	time.Sleep(20 * time.Millisecond)
	allowed := int32(agentSpawnBurst + 1 + time.Since(start)/agentSpawnEvery)
	if n := f.started.Load(); n > allowed {
		t.Fatalf("started %d processes in %v, want at most %d", n, time.Since(start), allowed)
	}
	if p := f.peak.Load(); p > maxAgentForwardersPerHost {
		t.Fatalf("%d forwarders ran at once, limit %d", p, maxAgentForwardersPerHost)
	}
	s.mu.Lock()
	procs, waiting := len(s.procs), len(s.waiting)
	s.mu.Unlock()
	if procs > 9 || waiting > maxAgentWaiting {
		t.Fatalf("%d forwarders and %d waiting sessions remembered after the churn", procs, waiting)
	}
	if n := logs.count(limitWarning); n > 1 {
		t.Fatalf("warned %d times about the limit, want at most once", n)
	}
}

func TestSpawnLimiter(t *testing.T) {
	const every = 20 * time.Millisecond
	l := newSpawnLimiter(3, every)
	ctx := context.Background()
	start := time.Now()
	for range 5 {
		if err := l.wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 2*every-every/2 {
		t.Fatalf("5 starts with a burst of 3 took %v, want about %v", d, 2*every)
	}
	// A stopped forwarder doesn't wait for its turn, or take one.
	done, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.wait(done); err == nil {
		t.Fatal("wait returned without error after its context ended")
	}
}

func TestDecodeSessionSnapshot(t *testing.T) {
	a, b := testSession(1), testSession(2)
	var many []string
	for i := range maxSnapshotSessions + 1 {
		many = append(many, `{"session_id":"`+testSession(i)+`"}`)
	}
	tests := []struct {
		name, in string
		want     []string
		bad      bool
	}{
		{"none", `{"sessions":[]}`, []string{}, false},
		{"two", `{"sessions":[{"session_id":"` + a + `","label":"x"},{"session_id":"` + b + `"}]}`, []string{a, b}, false},
		{"largest", `{"sessions":[` + strings.Join(many[1:], ",") + `]}`, testSessions(1, maxSnapshotSessions+1), false},
		{"not JSON", `{"sessions":[`, nil, true},
		{"empty", ``, nil, true},
		{"not an object", `[]`, nil, true},
		{"no list", `{}`, nil, true},
		{"null list", `{"sessions":null}`, nil, true},
		{"list of another type", `{"sessions":{}}`, nil, true},
		{"entry of another type", `{"sessions":["` + a + `"]}`, nil, true},
		{"entry without an ID", `{"sessions":[{"session_id":"` + a + `"},{}]}`, nil, true},
		{"ID of another type", `{"sessions":[{"session_id":7}]}`, nil, true},
		{"ID of another kind", `{"sessions":[{"session_id":"window:1"}]}`, nil, true},
		{"ID with odd characters", `{"sessions":[{"session_id":"session:1 --agent=/x"}]}`, nil, true},
		{"ID too long", `{"sessions":[{"session_id":"session:` + strings.Repeat("a", 128) + `"}]}`, nil, true},
		{"duplicate", `{"sessions":[{"session_id":"` + a + `"},{"session_id":"` + b + `"},{"session_id":"` + a + `"}]}`, nil, true},
		{"too many", `{"sessions":[` + strings.Join(many, ",") + `]}`, nil, true},
	}
	for _, tt := range tests {
		got, err := decodeSessionList(json.RawMessage(tt.in))
		if tt.bad {
			if err == nil {
				t.Errorf("%s: accepted as %d sessions", tt.name, len(got))
			}
			continue
		}
		if err != nil || got == nil || strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("%s: got %d sessions, err %v", tt.name, len(got), err)
		}
	}
}

func TestDecodeSessionEvent(t *testing.T) {
	a := testSession(1)
	tests := []struct {
		in, typ, id string
		bad         bool
	}{
		{`{"type":"session_created","payload":{"session":{"session_id":"` + a + `","label":"x"}}}`, "session_created", a, false},
		{`{"type":"session_destroyed","payload":{"session_id":"` + a + `"}}`, "session_destroyed", a, false},
		{`{"type":"session_event","payload":{"session_id":"nonsense","event":{}}}`, "session_event", "", false},
		{`{"type":"something_new"}`, "something_new", "", false},
		{`{"type":"session_created","payload":{"session_id":"` + a + `"}}`, "", "", true},
		{`{"type":"session_created","payload":{"session":{"session_id":"block:1"}}}`, "", "", true},
		{`{"type":"session_created","payload":"` + a + `"}`, "", "", true},
		{`{"type":"session_created"}`, "", "", true},
		{`{"type":"session_destroyed","payload":{"session":{"session_id":"` + a + `"}}}`, "", "", true},
		{`{"type":"session_destroyed","payload":{"session_id":""}}`, "", "", true},
		{`{"type":7}`, "", "", true},
		{`{"payload":{}}`, "", "", true},
		{`"session_created"`, "", "", true},
		{``, "", "", true},
	}
	for _, tt := range tests {
		typ, id, err := decodeSessionEvent(json.RawMessage(tt.in))
		if (err != nil) != tt.bad || typ != tt.typ || id != tt.id {
			t.Errorf("%s: got %q %q, err %v", tt.in, typ, id, err)
		}
	}
}

// fakeWatchUpstream is a Rex server as the session watch sees it: it answers
// session.attach_all with snapshot, sends events, and closes the connection
// if closes is set, or else keeps it open until the watch closes it.
func fakeWatchUpstream(t *testing.T, snapshot string, events []string, closes bool) *rex.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{rex.ControlSubprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		write := func(s string) { c.Write(ctx, websocket.MessageText, []byte(s)) }
		c.Read(ctx) // hello
		write(`{"type":"welcome","protocol":"` + rex.ControlSubprotocol + `","api_revision":31}`)
		_, data, err := c.Read(ctx)
		var req rex.Message
		if err != nil || json.Unmarshal(data, &req) != nil || req.Method != "session.attach_all" {
			t.Errorf("the watch's first request: %s %v", data, err)
			return
		}
		write(`{"type":"response","id":"` + req.ID + `","payload":` + snapshot + `}`)
		for _, ev := range events {
			write(`{"type":"event","payload":` + ev + `}`)
		}
		if closes {
			c.Close(websocket.StatusNormalClosure, "")
			return
		}
		c.Read(ctx)
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return rex.NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(srv.URL, "http://")})
}

func snapshotOf(ids []string) string {
	var entries []string
	for _, id := range ids {
		entries = append(entries, `{"session_id":"`+id+`"}`)
	}
	return `{"sessions":[` + strings.Join(entries, ",") + `]}`
}

func created(id string) string {
	return `{"type":"session_created","payload":{"session":{"session_id":"` + id + `"}}}`
}

func destroyed(id string) string {
	return `{"type":"session_destroyed","payload":{"session_id":"` + id + `"}}`
}

// running reports the sessions that have a forwarder, in order.
func (s *agentSupervisor) running() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id := range s.procs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return strings.Join(ids, ",")
}

func TestAgentWatchFollowsSessions(t *testing.T) {
	// 0 and 1 run; the snapshot drops 0 and lists 2; events add 3 and end 1.
	events := []string{
		`{"type":"session_event","payload":{"session_id":"` + testSession(2) + `","event":{"type":"block_created","payload":{}}}}`,
		created(testSession(3)), created(testSession(3)), destroyed(testSession(1)), destroyed(testSession(9)),
	}
	srv := fakeWatchUpstream(t, snapshotOf(testSessions(1, 3)), events, true)
	s, f, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
	s.reconcile(ctx, testSessions(0, 2))
	if err := s.watch(ctx); err != errConnClosed {
		t.Fatalf("watch: %v, want the connection's end", err)
	}
	if got, want := s.running(), testSession(2)+","+testSession(3); got != want {
		t.Fatalf("forwarders for %s, want %s", got, want)
	}
	eventually(t, "the stopped forwarders to go", func() bool { return f.running.Load() == 2 })
}

// A snapshot or event that isn't valid ends the watch with an error, for run
// to watch again, and stops no forwarder: the sessions are unknown, not gone.
func TestAgentWatchMalformed(t *testing.T) {
	tests := []struct {
		name, snapshot string
		events         []string
		want           string // in the error
		running        []string
	}{
		{"snapshot without a list", `{}`, nil, "invalid session snapshot", testSessions(0, 3)},
		{"snapshot of another type", `"none"`, nil, "invalid session snapshot", testSessions(0, 3)},
		{"snapshot with one bad ID", snapshotOf([]string{testSession(7), "session:"}), nil, "invalid session snapshot", testSessions(0, 3)},
		{"snapshot with a duplicate", snapshotOf([]string{testSession(7), testSession(7)}), nil, "invalid session snapshot", testSessions(0, 3)},
		{"snapshot too large", snapshotOf(testSessions(0, maxSnapshotSessions+1)), nil, "invalid session snapshot", testSessions(0, 3)},
		// Events before the bad one count; those after it are not read.
		{"event with a bad ID", snapshotOf(testSessions(0, 3)), []string{destroyed(testSession(0)), created("session:../x"), destroyed(testSession(1))}, "invalid session event", testSessions(1, 3)},
		{"event of another shape", snapshotOf(testSessions(0, 3)), []string{`{"type":"session_destroyed","payload":[]}`, destroyed(testSession(1))}, "invalid session event", testSessions(0, 3)},
		{"event without a type", snapshotOf(testSessions(0, 3)), []string{`{}`, destroyed(testSession(1))}, "invalid session event", testSessions(0, 3)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeWatchUpstream(t, tt.snapshot, tt.events, false)
			s, f, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
			s.reconcile(ctx, testSessions(0, 3))
			err := s.watch(ctx)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("watch: %v, want %q", err, tt.want)
			}
			if got, want := s.running(), strings.Join(tt.running, ","); got != want {
				t.Fatalf("forwarders for %s, want %s", got, want)
			}
			eventually(t, "the forwarders to settle", func() bool { return int(f.running.Load()) == len(tt.running) })
		})
	}
}

// An empty snapshot, unlike a malformed one, does stop every forwarder.
func TestAgentWatchEmptySnapshot(t *testing.T) {
	srv := fakeWatchUpstream(t, `{"sessions":[]}`, nil, true)
	s, f, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
	s.reconcile(ctx, testSessions(0, 3))
	eventually(t, "the forwarders to start", func() bool { return f.running.Load() == 3 })
	if err := s.watch(ctx); err != errConnClosed {
		t.Fatalf("watch: %v, want the connection's end", err)
	}
	eventually(t, "the forwarders to stop", func() bool { return f.running.Load() == 0 && s.running() == "" })
}

// A host that reports sessions without end gets its capped number of
// forwarders and a bounded number of process starts, and nothing grows.
func TestAgentWatchEventFlood(t *testing.T) {
	var events []string
	for i := range 4000 {
		events = append(events, created(testSession(i)))
	}
	for i := range 4000 { // sessions that come and go, some of them known
		events = append(events, created(testSession(3990+i)), destroyed(testSession(3990+i-8)))
	}
	srv := fakeWatchUpstream(t, snapshotOf(testSessions(100000, 100000+maxSnapshotSessions)), events, true)
	s, f, logs, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
	start := time.Now()
	if err := s.watch(ctx); err != errConnClosed {
		t.Fatalf("watch: %v, want the connection's end", err)
	}
	time.Sleep(20 * time.Millisecond)
	if p := f.peak.Load(); p != maxAgentForwardersPerHost {
		t.Errorf("%d forwarders ran at once, want the limit of %d", p, maxAgentForwardersPerHost)
	}
	if n, allowed := f.started.Load(), int32(agentSpawnBurst+1+time.Since(start)/agentSpawnEvery); n > allowed {
		t.Errorf("started %d processes in %v, want at most %d", n, time.Since(start), allowed)
	}
	s.mu.Lock()
	procs, waiting := len(s.procs), len(s.waiting)
	s.mu.Unlock()
	if procs > maxAgentForwardersPerHost || waiting > maxAgentWaiting {
		t.Errorf("%d forwarders and %d waiting sessions remembered", procs, waiting)
	}
	if len(s.slots) > maxAgentForwardersPerHost || len(s.global) > maxAgentForwardersPerHost {
		t.Errorf("%d slots of this host and %d of all hosts taken", len(s.slots), len(s.global))
	}
	if n := logs.count(limitWarning); n != 1 {
		t.Errorf("warned %d times about the limit, want once", n)
	}
}

// clientReaders counts the goroutines that read a connection of prexy's own.
func clientReaders() int {
	buf := make([]byte, 8<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "rex.(*Client).read")
}

// A watch that gives up its connection leaves nothing of it behind, even
// when the upstream has sent more events than the watch took: the reader
// that waits to hand one over stops, and the events it holds are released.
func TestAgentWatchLeavesNoReader(t *testing.T) {
	const other = `{"type":"other","payload":{}}`
	var events []string
	for range 400 {
		events = append(events, other)
	}
	events = append(events, created("nope"))
	for range 400 {
		events = append(events, other)
	}
	for range 4 {
		srv := fakeWatchUpstream(t, snapshotOf(nil), events, false)
		s, _, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
		if err := s.watch(ctx); err == nil || !strings.Contains(err.Error(), "invalid session event") {
			t.Fatalf("watch: %v, want an invalid event", err)
		}
	}
	eventually(t, "the watches' readers to stop", func() bool { return clientReaders() == 0 })
}

// The watch's first request has a time limit like its connection: an
// upstream that never answers it doesn't hold the watch for good.
func TestAgentWatchSnapshotTimesOut(t *testing.T) {
	srv := fakeControlUpstream(t, fakeWelcome, nil)
	s, _, _, ctx := testSupervisor(t, srv, make(chan struct{}, maxAgentForwarders))
	s.setup = 100 * time.Millisecond
	start := time.Now()
	if err := s.watch(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("watch: %v, want a timeout", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the watch waited %v for its snapshot", d)
	}
	eventually(t, "the watch's reader to stop", func() bool { return clientReaders() == 0 })
}

// A host whose sessions come and go, or whose forwarders keep exiting,
// decides how often a forwarder starts. The lines about that are limited.
func TestAgentForwarderLogLimited(t *testing.T) {
	s, _, logs, ctx := testSupervisor(t, nil, make(chan struct{}, maxAgentForwarders))
	s.spawns = newSpawnLimiter(agentSpawnBurst, time.Microsecond)
	started := make(chan struct{}, 1)
	s.start = func(ctx context.Context, _ string) (string, error) {
		started <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	}
	const sessions = 10 * logBurst
	for i := range sessions {
		s.ensure(ctx, testSession(i))
		<-started
		s.stop(testSession(i))
		eventually(t, "the forwarder to stop", func() bool { return len(s.slots) == 0 })
	}
	if n := logs.count("SSH agent forwarding: starting"); n == 0 || n > logBurst {
		t.Errorf("%d log lines for %d forwarders started, want between 1 and %d", n, sessions, logBurst)
	}
}
