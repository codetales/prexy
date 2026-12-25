package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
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

type fakeInspector struct {
	sessions map[string][]string
	windows  map[string][]string // by session
	blocks   map[string][]string // by session
	down     map[string]bool
}

func (f *fakeInspector) Sessions(_ context.Context, up string) ([]string, error) {
	if f.down[up] {
		return nil, errors.New("down")
	}
	return f.sessions[up], nil
}
func (f *fakeInspector) Windows(_ context.Context, up, s string) ([]string, error) {
	return f.windows[s], nil
}
func (f *fakeInspector) Blocks(_ context.Context, up, s string) ([]string, error) {
	return f.blocks[s], nil
}

func newTestAuth(t *testing.T, permsA ...string) (*Authorizer, *config.Upstream, *fakeInspector) {
	t.Helper()
	a := &config.Upstream{Name: "a", Permissions: permsA}
	b := &config.Upstream{Name: "b", Permissions: []string{"session.select"}}
	fi := &fakeInspector{
		sessions: map[string][]string{"a": {sessA, sessA2}, "b": {sessB}},
		windows:  map[string][]string{sessA: {winA}, sessA2: {winA2}},
		blocks:   map[string][]string{sessA: {blockA}, sessB: {blockB}},
		down:     map[string]bool{},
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

// A session another host reported earlier stays off limits while that host is unreachable.
func TestDecideRemembersOtherHosts(t *testing.T) {
	auth, up, fi := newTestAuth(t, "session.select")
	req := ActionRequest{Action: "session.select", Args: json.RawMessage(`{"session_id":"` + sessA + `"}`)}
	if v := auth.Decide(context.Background(), up, req); !v.Allowed() {
		t.Fatalf("first decide: %+v", v)
	}
	// Host a now also claims host b's session, while b is unreachable.
	fi.sessions["a"] = append(fi.sessions["a"], sessB)
	fi.down["b"] = true
	req.Args = json.RawMessage(`{"session_id":"` + sessB + `"}`)
	if v := auth.Decide(context.Background(), up, req); v.Code != codeRefused {
		t.Fatalf("claimed session: %+v, want refused", v)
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
