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
	b := &config.Upstream{Name: "b", Permissions: []string{"session.select"}}
	fi := &fakeInspector{
		sessions: map[string][]string{"a": {sessA, sessA2}, "b": {sessB}},
		windows:  map[string][]string{sessA: {winA}, sessA2: {winA2}},
		blocks:   map[string][]string{sessA: {blockA}, sessB: {blockB}},
		down:     map[string]bool{},
		broken:   map[string]bool{},
	}
	return NewAuthorizer([]*config.Upstream{a, b}, fi), a, fi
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
		{"other host session", []string{"session.select"}, sel(`{"session_id":"` + sessB + `"}`), codeRefused},
		{"unknown session", []string{"session.select"}, sel(`{"session_id":"session:0193a1b2-ffff"}`), codeRefused},
		{"window of other session", []string{"session.select"}, sel(`{"session_id":"` + sessA + `","window_id":"` + winA2 + `"}`), codeNotFound},
		{"envelope other host", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessB}, codeRefused},
		{"envelope own", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA2}, ""},
		{"envelope block own", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA, BlockID: blockA}, ""},
		{"envelope block other host", []string{"session.select"}, ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`), SessionID: sessA, BlockID: blockB}, codeRefused},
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

// A session another host reported earlier stays off limits while that host is
// unreachable, whether or not prexy still decides without it.
func TestDecideRemembersOtherHosts(t *testing.T) {
	for _, mayBeOffline := range []bool{false, true} {
		for _, wait := range []time.Duration{0, inventoryFresh + time.Second, 100 * time.Hour} {
			auth, up, fi := newTestAuth(t, "session.select")
			auth.upstreams[1].MayBeOffline = mayBeOffline
			clock := newTestClock(auth)
			if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
				t.Fatalf("first decide: %+v", v)
			}
			fi.sessions["a"] = append(fi.sessions["a"], sessB)
			fi.down["b"] = true
			clock.advance(wait)
			if v := auth.Decide(context.Background(), up, selectSession(sessB)); v.Code != codeRefused {
				t.Fatalf("may be offline %v, %v later: %+v, want refused", mayBeOffline, wait, v)
			}
		}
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
// the real ones: the two listings together take less than the whole.
func newTimedAuth(t *testing.T) (*Authorizer, *config.Upstream, *fakeInspector) {
	auth, up, fi := newTestAuth(t, "session.select")
	auth.decideTimeout, auth.ownTimeout, auth.peerTimeout = 500*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
	return auth, up, fi
}

func TestDecideTimeBudgets(t *testing.T) {
	if ownTimeout+peerTimeout >= decideTimeout {
		t.Fatalf("the requester (%v) and the other hosts (%v) leave nothing of the decision's time (%v)", ownTimeout, peerTimeout, decideTimeout)
	}
}

// A decision that ran out of time is a refusal, whatever prexy knew: the
// lookups it needed were cut short, and a lookup that is cut short looks
// like a host that is offline.
func TestDecideOutOfTimeRefuses(t *testing.T) {
	for _, mayBeOffline := range []bool{false, true} {
		for name, expire := range map[string]func() (context.Context, context.CancelFunc){
			"canceled": func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
			"expired": func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
			"too short for the other host": func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 150*time.Millisecond)
			},
		} {
			auth, up, fi := newTimedAuth(t)
			auth.upstreams[1].MayBeOffline = mayBeOffline
			// An earlier decision listed host b, so its sessions are cached.
			if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
				t.Fatalf("first decide: %+v", v)
			}
			// Host b can't be reached now, which alone would let the cache do.
			fi.down["b"] = true
			ctx, cancel := expire()
			v := auth.Decide(ctx, up, selectSession(sessA))
			cancel()
			if v.Allowed() || !strings.HasSuffix(v.Message, "nothing was done.") {
				t.Errorf("%s, may be offline %v: %+v, want a refusal", name, mayBeOffline, v)
			}
		}
	}
}

// A requester that is slow to list its own sessions does not take the other
// hosts' time: each of them still has all of its own, is asked, and its
// answer counts. This is what keeps a host from claiming another host's
// session by stalling until the others look offline.
func TestDecideSlowRequesterLeavesPeersTheirTime(t *testing.T) {
	for _, mayBeOffline := range []bool{false, true} {
		// Host a claims a session that host b has made since it was last
		// listed, if it ever was.
		claim := func() (*Authorizer, *config.Upstream, *fakeInspector) {
			auth, up, fi := newTimedAuth(t)
			auth.upstreams[1].MayBeOffline = mayBeOffline
			if !mayBeOffline {
				fi.sessions["b"] = nil
				if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
					t.Fatalf("first decide: %+v", v)
				}
				fi.sessions["b"] = []string{sessB}
			}
			fi.sessions["a"] = append(fi.sessions["a"], sessB)
			fi.setSlow("b", auth.peerTimeout-50*time.Millisecond) // host b takes most of its time
			return auth, up, fi
		}
		// Host a answers just within its time.
		auth, up, fi := claim()
		fi.setSlow("a", auth.ownTimeout-50*time.Millisecond)
		asked := fi.listings("b")
		v := auth.Decide(context.Background(), up, selectSession(sessB))
		if v.Allowed() || v.Code != codeRefused || v.Peers != "b=live" {
			t.Errorf("may be offline %v: %+v, want refused with host b asked", mayBeOffline, v)
		}
		if fi.listings("b") != asked+1 {
			t.Errorf("may be offline %v: host b was not asked for its sessions", mayBeOffline)
		}
		// A requester that takes longer than its time is refused, whether
		// it answers just before the decision's time is up, which would
		// leave host b none, or after.
		for _, d := range []time.Duration{auth.ownTimeout + 50*time.Millisecond, auth.decideTimeout - 50*time.Millisecond, auth.decideTimeout + 50*time.Millisecond} {
			auth, up, fi := claim()
			fi.setSlow("a", d)
			if v := auth.Decide(context.Background(), up, selectSession(sessB)); v.Allowed() {
				t.Errorf("may be offline %v, requester takes %v: %+v, want a refusal", mayBeOffline, d, v)
			}
		}
	}
}

// Another host that doesn't answer within its time counts as unreachable,
// as it did have that time: prexy then goes by what it listed before, and
// the decision still ends within its own time.
func TestDecidePeerStalls(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		listed, mayBeOffline bool
		allowed              bool
		peers                string
	}{
		{"listed before", true, false, true, "b=cached(0s)"},
		{"never listed", false, false, false, "b=unknown"},
		{"never listed, may be offline", false, true, true, "b=unknown"},
	} {
		auth, up, fi := newTimedAuth(t)
		auth.upstreams[1].MayBeOffline = tt.mayBeOffline
		if tt.listed {
			auth.Decide(context.Background(), up, selectSession(sessA))
		}
		fi.setSlow("b", time.Minute)
		start := time.Now()
		v := auth.Decide(context.Background(), up, selectSession(sessA))
		if v.Allowed() != tt.allowed || v.Peers != tt.peers {
			t.Errorf("%s: %+v, want allowed %v with peers %s", tt.name, v, tt.allowed, tt.peers)
		}
		if d := time.Since(start); d > auth.decideTimeout {
			t.Errorf("%s: the decision took %v", tt.name, d)
		}
		// What it listed before still counts against the requester.
		fi.sessions["a"] = append(fi.sessions["a"], sessB)
		if v := auth.Decide(context.Background(), up, selectSession(sessB)); tt.listed && v.Code != codeRefused {
			t.Errorf("%s: host b's session: %+v, want refused", tt.name, v)
		}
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

// A host decides how many actions it asks for, and each decision asks
// every host. Past decideBurst at once, and one every decideEvery after,
// the request is refused without asking anyone.
func TestDecideRateLimited(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	// Requests that are refused before any host is asked cost nothing.
	for range 10 * decideBurst {
		auth.Decide(context.Background(), up, ActionRequest{Action: "client.url.open"})
		auth.Decide(context.Background(), up, selectSession("nope"))
	}
	for i := range decideBurst {
		if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() {
			t.Fatalf("decision %d: %+v", i+1, v)
		}
	}
	asked := fi.listings("a") + fi.listings("b")
	if asked != 2*decideBurst {
		t.Fatalf("the hosts were asked %d times for %d decisions", asked, decideBurst)
	}
	for range 1000 {
		v := auth.Decide(context.Background(), up, selectSession(sessA))
		if v.Allowed() || v.Code != codeRefused || !strings.Contains(v.Message, "too many") || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Fatalf("past the limit: %+v, want refused", v)
		}
	}
	if n := fi.listings("a") + fi.listings("b"); n != asked {
		t.Errorf("the hosts were asked %d more times past the limit", n-asked)
	}
	// Another host's decisions are its own.
	if v := auth.Decide(context.Background(), auth.upstreams[1], selectSession(sessB)); !v.Allowed() {
		t.Errorf("host b, while host a is past its limit: %+v", v)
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

// A list of sessions longer than prexy checks is not cut short: the decision
// it is needed for is a refusal, whichever host sent it.
func TestDecideListTooLong(t *testing.T) {
	long := append(testSessions(0, maxListedIDs), sessA)
	for _, host := range []string{"a", "b"} {
		auth, up, fi := newTestAuth(t, "session.select")
		fi.sessions[host] = long
		v := auth.Decide(context.Background(), up, selectSession(sessA))
		if v.Allowed() || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Fatalf("host %s lists %d sessions: %+v, want a refusal", host, len(long), v)
		}
		if host == "b" && !strings.Contains(v.Message, `host "b"`) {
			t.Errorf("the refusal does not name the host: %s", v.Message)
		}
		if n := len(auth.known[host].sessionsOrNil()); n != 0 {
			t.Errorf("%d sessions of the overlong list were kept", n)
		}
		// The longest list prexy accepts is checked in full.
		fi.sessions[host] = long[1:]
		if v := auth.Decide(context.Background(), up, selectSession(sessA)); v.Allowed() != (host == "a") {
			t.Fatalf("host %s lists %d sessions, the claimed one last: %+v", host, len(long)-1, v)
		}
	}
}

func (inv *inventory) sessionsOrNil() map[string]time.Time {
	if inv == nil {
		return nil
	}
	return inv.sessions
}

// A session another host listed stays that host's for a while after the host
// stops listing it, then is forgotten.
func TestDecideSessionRetention(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	decide := func() Verdict { return auth.Decide(context.Background(), up, selectSession(sessB)) }
	auth.Decide(context.Background(), up, selectSession(sessA)) // host b lists sessB
	fi.sessions["a"] = append(fi.sessions["a"], sessB)
	fi.sessions["b"] = nil
	if v := decide(); v.Code != codeRefused {
		t.Fatalf("just after host b stopped listing it: %+v, want refused", v)
	}
	clock.advance(sessionRetention - time.Second)
	if v := decide(); v.Code != codeRefused {
		t.Fatalf("within the retention: %+v, want refused", v)
	}
	// While host b can't be asked, nothing it listed is forgotten.
	fi.down["b"] = true
	clock.advance(10 * sessionRetention)
	if v := decide(); v.Code != codeRefused {
		t.Fatalf("host b unreachable: %+v, want refused", v)
	}
	fi.down["b"] = false
	if v := decide(); !v.Allowed() {
		t.Fatalf("after the retention: %+v, want allowed", v)
	}
	if n := len(auth.known["b"].sessions); n != 0 {
		t.Fatalf("%d sessions of host b still remembered", n)
	}
}

// A host that lists more sessions over time than prexy remembers makes prexy
// forget some. While it can't tell which, it refuses every session another
// host claims, and it never keeps more than the limit.
func TestDecideSessionHistoryBounded(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	decide := func(id string) Verdict { return auth.Decide(context.Background(), up, selectSession(id)) }
	first := testSession(0)
	fi.sessions["a"] = append(fi.sessions["a"], first)
	for i := 0; len(auth.known["b"].sessionsOrNil()) < maxKnownSessions; i++ {
		fi.sessions["b"] = testSessions(i*maxListedIDs, (i+1)*maxListedIDs)
		// Host a claims a session host b listed first.
		if v := decide(first); v.Code != codeRefused {
			t.Fatalf("listing %d: %+v, want refused", i, v)
		}
		clock.advance(time.Second)
	}
	// The next listing doesn't fit. Whatever is forgotten, nothing is allowed.
	fi.sessions["b"] = testSessions(1_000_000, 1_000_000+maxListedIDs)
	for _, id := range []string{first, sessA} {
		v := decide(id)
		if v.Allowed() || !strings.Contains(v.Message, `host "b"`) || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Fatalf("over the limit, %s: %+v, want a refusal that names host b", id, v)
		}
	}
	if n := len(auth.known["b"].sessions); n > maxKnownSessions {
		t.Fatalf("%d sessions remembered, limit %d", n, maxKnownSessions)
	}
	for _, id := range fi.sessions["b"] {
		if _, ok := auth.known["b"].sessions[id]; !ok {
			t.Fatalf("forgot %s, which host b lists now", id)
		}
	}
	// It stays so until what was forgotten would have been forgotten anyway.
	fi.sessions["b"] = []string{sessB}
	clock.advance(sessionRetention - time.Second)
	if v := decide(sessA); v.Allowed() {
		t.Fatalf("before the retention has passed: %+v", v)
	}
	clock.advance(2 * time.Second)
	if v := decide(sessA); !v.Allowed() {
		t.Fatalf("after the retention has passed: %+v", v)
	}
	clock.advance(sessionRetention + time.Second)
	if v := decide(first); !v.Allowed() {
		t.Fatalf("a session host b stopped listing long ago: %+v", v)
	}
	if n := len(auth.known["b"].sessions); n != 1 {
		t.Fatalf("%d sessions of host b remembered, want 1", n)
	}
}

// A host that prexy has not reached since it started has unknown sessions,
// not none: until it answers once, the other hosts' session.select is
// refused, and the refusal names it.
func TestDecidePeerNeverReached(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	fi.down["b"] = true
	// Host a knows the ID of a session of host b and lists it as its own.
	fi.sessions["a"] = append(fi.sessions["a"], sessB)
	for _, id := range []string{sessA, sessB} {
		v := auth.Decide(context.Background(), up, selectSession(id))
		if v.Code != codeRefused || !strings.Contains(v.Message, `host "b" can't be reached`) || !strings.Contains(v.Message, "since it started") || !strings.HasSuffix(v.Message, "nothing was done.") {
			t.Fatalf("%s: %+v, want a refusal that names host b", id, v)
		}
		if v.Peers != "b=unknown" {
			t.Errorf("peers = %q", v.Peers)
		}
	}
	if auth.known["b"] != nil {
		t.Fatalf("an inventory was recorded for a host that never answered: %+v", auth.known["b"])
	}
	// Once it answers, its sessions are known.
	fi.down["b"] = false
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() || v.Peers != "b=live" {
		t.Fatalf("after host b came up: %+v", v)
	}
	if v := auth.Decide(context.Background(), up, selectSession(sessB)); v.Code != codeRefused {
		t.Fatalf("host b's session, claimed by host a: %+v, want refused", v)
	}
}

// While a host can't be reached, its last list counts for inventoryFresh.
// After that the host's sessions are no longer known, and prexy refuses until
// it answers again.
func TestDecidePeerInventoryGoesStale(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	decide := func(id string) Verdict { return auth.Decide(context.Background(), up, selectSession(id)) }
	if v := decide(sessA); !v.Allowed() || v.Peers != "b=live" {
		t.Fatalf("both up: %+v", v)
	}
	fi.down["b"] = true
	clock.advance(inventoryFresh)
	if v := decide(sessA); !v.Allowed() || v.Peers != "b=cached(2m0s)" {
		t.Fatalf("host b down, list still fresh: %+v", v)
	}
	// A cached list is not refreshed by being used.
	clock.advance(time.Second)
	v := decide(sessA)
	if v.Code != codeRefused || !strings.Contains(v.Message, `host "b" can't be reached`) || !strings.Contains(v.Message, "2m1s ago") || v.Peers != "b=cached(2m1s)" {
		t.Fatalf("host b down, list stale: %+v", v)
	}
	clock.advance(24 * time.Hour)
	if v := decide(sessA); v.Code != codeRefused {
		t.Fatalf("host b down for a day: %+v", v)
	}
	// The host recovers, with a new session that host a also claims.
	const newB = "session:0193a1b2-0000-7000-8000-0000000000b2"
	fi.down["b"] = false
	fi.sessions["b"] = append(fi.sessions["b"], newB)
	fi.sessions["a"] = append(fi.sessions["a"], newB)
	if v := decide(sessA); !v.Allowed() || v.Peers != "b=live" {
		t.Fatalf("host b back: %+v", v)
	}
	if v := decide(newB); v.Code != codeRefused {
		t.Fatalf("host b's new session, claimed by host a: %+v", v)
	}
}

// What a fresh cached list can't show: a session the unreachable host made
// after it. This is the gap inventoryFresh leaves open, and no more.
func TestDecidePeerCachedListMissesNewSessions(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	clock := newTestClock(auth)
	auth.Decide(context.Background(), up, selectSession(sessA))
	const newB = "session:0193a1b2-0000-7000-8000-0000000000b2"
	fi.down["b"] = true
	fi.sessions["a"] = append(fi.sessions["a"], newB)
	clock.advance(inventoryFresh)
	if v := auth.Decide(context.Background(), up, selectSession(newB)); !v.Allowed() {
		t.Fatalf("within inventoryFresh: %+v", v)
	}
	clock.advance(time.Second)
	if v := auth.Decide(context.Background(), up, selectSession(newB)); v.Allowed() {
		t.Fatalf("past inventoryFresh: %+v", v)
	}
}

// A host configured as one that may be offline does not block the others
// while it can't be reached: prexy goes by its last list, or by none.
func TestDecidePeerMayBeOffline(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	auth.upstreams[1].MayBeOffline = true
	clock := newTestClock(auth)
	decide := func(id string) Verdict { return auth.Decide(context.Background(), up, selectSession(id)) }
	fi.down["b"] = true
	if v := decide(sessA); !v.Allowed() || v.Peers != "b=unknown" {
		t.Fatalf("host b never reached: %+v", v)
	}
	fi.down["b"] = false
	decide(sessA)
	fi.down["b"] = true
	clock.advance(100 * time.Hour)
	if v := decide(sessA); !v.Allowed() || v.Peers != "b=cached(100h0m0s)" {
		t.Fatalf("host b long gone: %+v", v)
	}
	// Reached but without a usable answer is not offline: refuse.
	fi.down["b"], fi.broken["b"] = false, true
	v := decide(sessA)
	if v.Code != codeRefused || !strings.Contains(v.Message, `host "b"`) || v.Peers != "b=invalid" {
		t.Fatalf("host b answers badly: %+v", v)
	}
	// The setting is the unreachable host's: host a's own does not excuse host b.
	auth.upstreams[0].MayBeOffline, auth.upstreams[1].MayBeOffline = true, false
	fi.down["b"], fi.broken["b"] = true, false
	if v := decide(sessA); v.Code != codeRefused {
		t.Fatalf("only host a may be offline: %+v", v)
	}
}

// A host that is reached and gives no usable list is never taken for one
// without sessions, however fresh its last list is.
func TestDecidePeerAnswersBadly(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	auth.Decide(context.Background(), up, selectSession(sessA))
	fi.broken["b"] = true
	v := auth.Decide(context.Background(), up, selectSession(sessA))
	if v.Code != codeRefused || !strings.Contains(v.Message, `host "b" did not give prexy a list`) {
		t.Fatalf("%+v", v)
	}
}

// With several peers, every one must be checkable, and the log names each.
func TestDecideSeveralPeers(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	auth.upstreams = append(auth.upstreams, &config.Upstream{Name: "c", MayBeOffline: true}, &config.Upstream{Name: "d"})
	fi.down["c"] = true
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() || v.Peers != "b=live c=unknown d=live" {
		t.Fatalf("%+v", v)
	}
	fi.down["d"] = true
	if v := auth.Decide(context.Background(), up, selectSession(sessA)); !v.Allowed() || v.Peers != "b=live c=unknown d=cached(0s)" {
		t.Fatalf("%+v", v)
	}
	// A decision that doesn't depend on the peers doesn't ask them.
	if v := auth.Decide(context.Background(), up, ActionRequest{Action: "client.url.open"}); v.Peers != "" {
		t.Fatalf("peers = %q", v.Peers)
	}
}
