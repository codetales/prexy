package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
)

const (
	sessA  = "session:0193a1b2-0000-7000-8000-00000000000a"
	sessA2 = "session:0193a1b2-0000-7000-8000-0000000000a2"
	sessB  = "session:0193a1b2-0000-7000-8000-00000000000b"
	winA   = "window:0193a1b2-0000-7000-8000-00000000001a"
	winA2  = "window:0193a1b2-0000-7000-8000-0000000001a2"
	blockA = "block:0193a1b2-0000-7000-8000-00000000002a"
	blockB = "block:0193a1b2-0000-7000-8000-00000000002b"
)

// fakeInspector answers queries from maps. Like serverInspector it honours
// the query's context, and reports a query whose time ran out before the
// upstream answered the way a connection that timed out is reported: as
// unreachable, which is the error a decision must not take for "offline".
type fakeInspector struct {
	sessions map[string][]string
	windows  map[string][]string // by session
	blocks   map[string][]string // by session
	down     map[string]bool     // upstreams that can't be reached
	broken   map[string]bool     // upstreams that are reached and give no usable answer

	mu    sync.Mutex
	slow  map[string]time.Duration // how long an upstream takes to answer a query
	asked map[string]int           // session listings, by upstream
}

// wait takes as long as upstream up takes to answer, or fails when ctx ends first.
func (f *fakeInspector) wait(ctx context.Context, up string) error {
	f.mu.Lock()
	d := f.slow[up]
	f.mu.Unlock()
	if ctx.Err() == nil && d == 0 {
		return nil
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrUnreachable, ctx.Err())
	}
}

// setSlow makes upstream up take d to answer each query from now on.
func (f *fakeInspector) setSlow(up string, d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.slow == nil {
		f.slow = map[string]time.Duration{}
	}
	f.slow[up] = d
}

// listings reports how often upstream up was asked for its sessions.
func (f *fakeInspector) listings(up string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[up]
}

func (f *fakeInspector) Sessions(ctx context.Context, up string) ([]string, error) {
	f.mu.Lock()
	if f.asked == nil {
		f.asked = map[string]int{}
	}
	f.asked[up]++
	f.mu.Unlock()
	if err := f.wait(ctx, up); err != nil {
		return nil, err
	}
	if f.down[up] {
		return nil, fmt.Errorf("%w: connection refused", ErrUnreachable)
	}
	if f.broken[up] {
		return nil, errors.New("invalid session.list result")
	}
	return f.sessions[up], nil
}
func (f *fakeInspector) Windows(ctx context.Context, up, s string) ([]string, error) {
	if err := f.wait(ctx, up); err != nil {
		return nil, err
	}
	return f.windows[s], nil
}
func (f *fakeInspector) Blocks(ctx context.Context, up, s string) ([]string, error) {
	if err := f.wait(ctx, up); err != nil {
		return nil, err
	}
	return f.blocks[s], nil
}

func newTestAuth(t testing.TB, permsA ...string) (*Authorizer, *config.Upstream, *fakeInspector) {
	t.Helper()
	a := &config.Upstream{Name: "a", Permissions: permsA}
	fi := &fakeInspector{
		sessions: map[string][]string{"a": {sessA, sessA2}, "b": {sessB}},
		windows:  map[string][]string{sessA: {winA}, sessA2: {winA2}},
		blocks:   map[string][]string{sessA: {blockA}, sessB: {blockB}},
		down:     map[string]bool{},
		broken:   map[string]bool{},
	}
	return NewAuthorizer(fi), a, fi
}

func TestDecide(t *testing.T) {
	sel := func(args string) ActionRequest {
		return ActionRequest{Action: "session.select", Args: json.RawMessage(args)}
	}
	tests := []struct {
		name  string
		perms []string
		req   ActionRequest
		code  string
	}{
		{"allowed", []string{"session.select"}, sel(`{"session_id":"` + sessA + `"}`), ""},
		{"allowed with window", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","window_id":"` + winA + `"}`), ""},
		{"no permission", nil, sel(`{"session_id":"` + sessA + `"}`), codeRefused},
		{"other action", []string{"session.select"}, ActionRequest{Action: "client.url.open", Args: json.RawMessage(`{"url":"https://x"}`)}, codeRefused},
		{"unknown action", []string{"session.select"}, ActionRequest{Action: "nope"}, codeRefused},
		{"repeated key", []string{"session.select"}, sel(`{"session_id":"` + sessB + `","session_id":"` + sessA + `"}`), codeBadRequest},
		{"repeated key, escaped", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","session\u005fid":"` + sessA + `"}`), codeBadRequest},
		{"key in another case", []string{"session.select"}, sel(`{"Session_ID":"` + sessA + `"}`), codeBadRequest},
		{"key in both cases", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","SESSION_ID":"` + sessB + `"}`), codeBadRequest},
		{"window in another case", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","Window_Id":"` + winA2 + `"}`), codeBadRequest},
		{"trailing data", []string{"session.select"}, sel(`{"session_id":"` + sessA + `"} {}`), codeBadRequest},
		{"extra key", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","x":1}`), codeBadRequest},
		{"missing session", []string{"session.select"}, sel(`{}`), codeBadRequest},
		{"null args", []string{"session.select"}, sel(`null`), codeBadRequest},
		{"array args", []string{"session.select"}, sel(`[1]`), codeBadRequest},
		{"number id", []string{"session.select"}, sel(`{"session_id":5}`), codeBadRequest},
		{"wrong kind", []string{"session.select"}, sel(`{"session_id":"` + strings.Replace(winA, "window", "x", 1) + `"}`), codeBadRequest},
		{"window as session", []string{"session.select"}, sel(`{"session_id":"` + winA + `"}`), codeBadRequest},
		{"odd characters", []string{"session.select"}, sel(`{"session_id":"session:a/../b"}`), codeBadRequest},
		{"empty window", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","window_id":""}`), codeBadRequest},
		{"other upstream session", []string{"session.select"}, sel(`{"session_id":"` + sessB + `"}`), codeRefused},
		{"unknown session", []string{"session.select"}, sel(`{"session_id":"session:0193a1b2-ffff"}`), codeRefused},
		{"window of other session", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","window_id":"` + winA2 + `"}`), codeNotFound},
		{"envelope other upstream", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessB}, codeRefused},
		{"envelope own", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA2}, ""},
		{"envelope block own", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA, BlockID: blockA}, ""},
		{"envelope block other upstream", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA, BlockID: blockB}, codeRefused},
		{"envelope block without session", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), BlockID: blockA}, codeBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, up, _ := newTestAuth(t, tt.perms...)
			v := auth.Decide(context.Background(), up, tt.req)
			if v.Code != tt.code || v.Allowed() != (tt.code == "") {
				t.Fatalf("code = %q (%s), allowed = %v, want %q", v.Code, v.Message, v.Allowed(), tt.code)
			}
			if v.Code != "" && !strings.HasSuffix(v.Message, "nothing was done.") {
				t.Errorf("message %q should end with 'nothing was done.'", v.Message)
			}
		})
	}
}

// An upstream's session list is its own word. An upstream that lists the ID of
// another upstream's session may select it: Prexy does not ask the other upstreams
// whose a session is, so one that is off holds nothing up.
func TestDecideTakesTheRequestersWord(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	fi.down["b"] = true
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
		t.Fatalf("own session while upstream b is off: %+v", v)
	}
	fi.sessions["a"] = append(fi.sessions["a"], sessB)
	if v := auth.Decide(context.Background(), up, selectSession(sessB)); !v.Allowed() {
		t.Fatalf("a session the requester lists: %+v", v)
	}
	if n := fi.listings("b"); n != 0 {
		t.Fatalf("upstream b was asked for its sessions %d times", n)
	}
}

func TestDecideRequesterUnreachable(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	fi.down["a"] = true
	v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`)})
	if v.Code != codeInternal {
		t.Fatalf("got %+v, want internal", v)
	}
}

// newTimedAuth is newTestAuth with short time limits, in the proportions of
// the real ones: the listing takes less than the whole.
func newTimedAuth(t *testing.T) (*Authorizer, *config.Upstream, *fakeInspector) {
	auth, up, fi := newTestAuth(t, "session.select")
	auth.decideTimeout, auth.ownTimeout = 500*time.Millisecond, 200*time.Millisecond
	return auth, up, fi
}

func TestDecideTimeBudgets(t *testing.T) {
	if ownTimeout >= decideTimeout {
		t.Fatalf("the requester's listing (%v) leaves nothing of the decision's time (%v)", ownTimeout, decideTimeout)
	}
}

// A decision whose time is up before it starts is a refusal.
func TestDecideOutOfTimeRefuses(t *testing.T) {
	for name, expire := range map[string]func() (context.Context, context.CancelFunc){
		"canceled": func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		},
		"expired": func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		},
	} {
		auth, up, _ := newTimedAuth(t)
		ctx, cancel := expire()
		v := auth.Decide(ctx, up, selectSession(sessA))
		cancel()
		if v.Allowed() || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Errorf("%s: %+v, want a refusal", name, v)
		}
	}
}

// A requester has ownTimeout to list its sessions. One that takes longer is
// refused, and the decision does not wait for it.
func TestDecideSlowRequesterRefused(t *testing.T) {
	auth, up, fi := newTimedAuth(t)
	fi.setSlow("a", auth.ownTimeout-50*time.Millisecond)
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
		t.Fatalf("a requester that answers within its time: %+v", v)
	}
	fi.setSlow("a", time.Minute)
	start := time.Now()
	v := auth.Decide(context.Background(), up, selectSession(sessA))
	if v.Allowed() || v.Code != codeInternal || !strings.HasSuffix(v.Message, "nothing was done.") {
		t.Fatalf("a requester that doesn't answer: %+v, want internal", v)
	}
	if d := time.Since(start); d > auth.decideTimeout {
		t.Fatalf("the decision took %v", d)
	}
}

// A list of sessions longer than Prexy checks is not cut short: the decision
// it is needed for is a refusal.
func TestDecideListTooLong(t *testing.T) {
	long := append(testSessions(0, maxListedIDs), sessA)
	auth, up, fi := newTestAuth(t, "session.select")
	fi.sessions["a"] = long
	v := auth.Decide(context.Background(), up, selectSession(sessA))
	if v.Allowed() || !strings.HasSuffix(v.Message, "nothing was done.") {
		t.Fatalf("%d sessions listed: %+v, want a refusal", len(long), v)
	}
	// The longest list Prexy accepts is checked in full.
	fi.sessions["a"] = long[1:]
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
		t.Fatalf("%d sessions listed, the selected one last: %+v", len(long)-1, v)
	}
}

// The lookups after the listings count too: when the session's windows
// can't be read within the decision's time, it is a refusal.
func TestDecideSlowWindowsRefused(t *testing.T) {
	auth, up, fi := newTimedAuth(t)
	slow := &slowWindows{fakeInspector: fi, delay: auth.decideTimeout}
	auth.inspect = slow
	start := time.Now()
	v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `","window_id":"` + winA + `"}`)})
	if v.Allowed() || !strings.HasSuffix(v.Message, "nothing was done.") {
		t.Fatalf("%+v, want a refusal", v)
	}
	if d := time.Since(start); d > 2*auth.decideTimeout {
		t.Errorf("the decision took %v", d)
	}
	// An Inspector that answers after the time is up, without an error, is
	// refused just the same: the check comes after every lookup.
	slow.ignoreContext = true
	if v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `","window_id":"` + winA + `"}`)}); v.Allowed() || v.Code != codeInternal {
		t.Fatalf("answer after the time was up: %+v, want internal", v)
	}
}

// slowWindows is a fakeInspector whose Windows takes delay.
type slowWindows struct {
	*fakeInspector
	delay         time.Duration
	ignoreContext bool
}

func (s *slowWindows) Windows(ctx context.Context, up, session string) ([]string, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		if !s.ignoreContext {
			return nil, ctx.Err()
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s.windows[session], nil
}

// An upstream decides how many actions it asks for, and each decision asks
// it for its sessions. Past decideBurst at once, and one every decideEvery after,
// the request is refused without asking anyone.
func TestDecideRateLimited(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	// Requests that are refused before any upstream is asked cost nothing.
	for range 10 * decideBurst {
		auth.Decide(context.Background(), up, ActionRequest{Action: "client.url.open"})
		auth.Decide(context.Background(), up, selectSession("nope"))
	}
	for i := range decideBurst {
		if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
			t.Fatalf("decision %d: %+v", i+1, v)
		}
	}
	asked := fi.listings("a")
	if asked != decideBurst {
		t.Fatalf("the upstream was asked %d times for %d decisions", asked, decideBurst)
	}
	for range 1000 {
		v := auth.Decide(context.Background(), up, selectSession(sessA))
		if v.Allowed() || v.Code != codeRefused || !strings.Contains(v.Message, "too many") || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Fatalf("past the limit: %+v, want refused", v)
		}
	}
	if n := fi.listings("a"); n != asked {
		t.Errorf("the upstream was asked %d more times past the limit", n-asked)
	}
	// Another upstream's decisions are its own.
	b := &config.Upstream{Name: "b", Permissions: []string{"session.select"}}
	if v := auth.Decide(context.Background(), b, selectSession(sessB)); !v.Allowed() {
		t.Errorf("upstream b, while upstream a is past its limit: %+v", v)
	}
	// One more for every decideEvery that passes, and a full burst after a
	// quiet spell.
	for _, tt := range []struct {
		wait time.Duration
		want int
	}{{decideEvery, 1}, {3 * decideEvery, 3}, {time.Hour, decideBurst}} {
		clock.advance(tt.wait)
		allowed := 0
		for range 2 * decideBurst {
			if auth.Decide(context.Background(), up, selectSession(sessA)).Allowed() {
				allowed++
			}
		}
		if allowed != tt.want {
			t.Errorf("%v later: %d decisions made, want %d", tt.wait, allowed, tt.want)
		}
	}
}

// Only an explicit approval allows: a Verdict nobody decided on denies.
func TestVerdictZeroValueDenies(t *testing.T) {
	if (Verdict{}).Allowed() {
		t.Fatal("the zero Verdict allows")
	}
	if (Verdict{Args: json.RawMessage(`{}`)}).Allowed() {
		t.Fatal("a Verdict with arguments but no approval allows")
	}
	if v := deny(codeRefused, "no"); v.Allowed() || v.Code != codeRefused {
		t.Fatalf("deny: %+v", v)
	}
	if v := allow(map[string]string{"a": "b"}); !v.Allowed() || string(v.Args) != `{"a":"b"}` {
		t.Fatalf("allow: %+v", v)
	}

	// A check that returns no verdict is a refusal the server can be told about.
	actions["test.undecided"] = actionSpec{permission: "session.select", check: func(context.Context, *Authorizer, *config.Upstream, ActionRequest) Verdict {
		return Verdict{}
	}}
	defer delete(actions, "test.undecided")
	auth, up, _ := newTestAuth(t, "session.select")
	v := auth.Decide(context.Background(), up, ActionRequest{Action: "test.undecided"})
	if v.Allowed() || v.Code != codeInternal || !strings.HasSuffix(v.Message, "nothing was done.") {
		t.Fatalf("undecided: %+v", v)
	}
}

// An allowed action's arguments are rebuilt from the values that were checked.
func TestDecideRebuildsArgs(t *testing.T) {
	auth, up, _ := newTestAuth(t, "session.select")
	for in, want := range map[string]string{
		`{ "window_id" : "` + winA + `", "session_id":"` + sessA + `" }`:     `{"session_id":"` + sessA + `","window_id":"` + winA + `"}`,
		`{"session_id":"session:0193a1b2\u002d0000-7000-8000-00000000000a"}`: `{"session_id":"` + sessA + `"}`,
	} {
		v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: json.RawMessage(in)})
		if !v.Allowed() || string(v.Args) != want {
			t.Errorf("%s: allowed = %v, args = %s, want %s", in, v.Allowed(), v.Args, want)
		}
	}
	v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessB + `"}`)})
	if v.Allowed() || v.Args != nil {
		t.Errorf("refused action has arguments: %+v", v)
	}
}

// testClock is a clock a test moves by hand.
type testClock struct{ t time.Time }

func (c *testClock) now() time.Time { return c.t }

func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestClock(a *Authorizer) *testClock {
	c := &testClock{t: time.Unix(1_800_000_000, 0)}
	a.now = c.now
	return c
}

func selectSession(id string) ActionRequest {
	return ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + id + `"}`)}
}
