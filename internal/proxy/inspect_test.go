package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/rex"
)

// fakeControlUpstream is a Rex server as prexy's own queries see it: after
// welcome, which it sends as given, it answers each request with the payload
// answers has for its method. A method without one gets no answer.
func fakeControlUpstream(t *testing.T, welcome string, answers map[string]string) *rex.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{rex.ControlSubprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(rex.MaxMessageBytes)
		ctx := r.Context()
		c.Read(ctx) // hello
		c.Write(ctx, websocket.MessageText, []byte(welcome))
		for {
			_, data, err := c.Read(ctx)
			var req rex.Message
			if err != nil || json.Unmarshal(data, &req) != nil {
				return
			}
			if payload, ok := answers[req.Method]; ok {
				c.Write(ctx, websocket.MessageText, []byte(`{"type":"response","id":"`+req.ID+`","seq":0,"payload":`+payload+`}`))
			}
		}
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return rex.NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(srv.URL, "http://")})
}

const fakeWelcome = `{"type":"welcome","protocol":"rex.control.v1","api_revision":31}`

func idList(key, field, format string, n int) string {
	var entries []string
	for i := range n {
		entries = append(entries, fmt.Sprintf(`{"%s":"`+format+`"}`, field, i))
	}
	return `{"` + key + `":[` + strings.Join(entries, ",") + `]}`
}

// Every answer to one of prexy's queries is taken whole or not at all: a
// list that is malformed, ambiguous or too long is an error, never a shorter
// or an empty list.
func TestInspectorReadsAnswersStrictly(t *testing.T) {
	const attached = `{"sessions":[]}`
	queries := map[string]struct {
		method, good string
		want         int
		call         func(si *serverInspector, ctx context.Context) ([]string, error)
		bad          []string
	}{
		"sessions": {
			"session.list", idList("sessions", "session_id", "session:%08d", maxListedIDs), maxListedIDs,
			func(si *serverInspector, ctx context.Context) ([]string, error) { return si.Sessions(ctx, "a") },
			[]string{
				idList("sessions", "session_id", "session:%08d", maxListedIDs+1),
				`{}`, `{"sessions":null}`, `[]`, `"x"`, `{"sessions":{}}`,
				`{"sessions":[{"session_id":"` + sessA + `"},{"session_id":"` + sessA + `"}]}`,
				`{"sessions":[{"session_id":"` + sessA + `"},{"session_id":"` + winA + `"}]}`,
				`{"sessions":[{"session_id":"` + sessA + `"},{}]}`,
				`{"sessions":[{"session_id":"` + sessA + `"}],"sessions":[]}`,
				`{"sessions":[],"Sessions":[{"session_id":"` + sessA + `"}]}`,
				`{"sessions":[{"session_id":"` + sessA + `","session_id":"` + sessB + `"}]}`,
				`{"sessions":[{"session_id":"` + sessA + `","Session_ID":"` + sessB + `"}]}`,
				`{"sessions":[{"session_id":"` + sessA + `","label":{"a":1,"a":2}}]}`,
			},
		},
		"windows": {
			"session.view", idList("windows", "window_id", "window:%08d", 3), 3,
			func(si *serverInspector, ctx context.Context) ([]string, error) { return si.Windows(ctx, "a", sessA) },
			[]string{
				idList("windows", "window_id", "window:%08d", maxListedIDs+1),
				`[]`, `{"windows":{}}`,
				`{"windows":[{"window_id":"` + winA + `"},{"window_id":"` + winA + `"}]}`,
				`{"windows":[{"window_id":"` + sessA + `"}]}`,
				`{"windows":[{"window_id":null}]}`,
				`{"windows":[],"windows":[{"window_id":"` + winA + `"}]}`,
				`{"windows":[],"Windows":[{"window_id":"` + winA + `"}]}`,
				`{"windows":[{"window_id":"` + winA + `","Window_ID":"` + winA2 + `"}]}`,
			},
		},
		"blocks": {
			"session.list_blocks", idList("blocks", "block_id", "block:%08d", 3), 3,
			func(si *serverInspector, ctx context.Context) ([]string, error) { return si.Blocks(ctx, "a", sessA) },
			[]string{
				idList("blocks", "block_id", "block:%08d", maxListedIDs+1),
				`[]`, `{"blocks":"none"}`,
				`{"blocks":[{"block_id":"` + blockA + `"},{"block_id":"` + blockA + `"}]}`,
				`{"blocks":[{"block_id":"` + winA + `"}]}`,
				`{"blocks":[{"block_id":"` + blockA + `"}],"blocks":[]}`,
				`{"blocks":[{"block_id":"` + blockA + `","BLOCK_ID":"` + blockB + `"}]}`,
			},
		},
	}
	for name, q := range queries {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			inspector := func(answer string) *serverInspector {
				srv := fakeControlUpstream(t, fakeWelcome, map[string]string{"session.attach_all": attached, q.method: answer})
				return &serverInspector{servers: map[string]*rex.Server{"a": srv}}
			}
			ids, err := q.call(inspector(q.good), ctx)
			if err != nil || len(ids) != q.want {
				t.Fatalf("good answer: %d IDs, %v", len(ids), err)
			}
			for _, bad := range q.bad {
				if ids, err := q.call(inspector(bad), ctx); err == nil || ids != nil {
					t.Errorf("%s: read as %d IDs, %v", tail(bad, 120), len(ids), err)
				}
			}
		})
	}
}

// A query fails, within its time, against an upstream that settles on
// another API revision, never answers, or sends something that isn't a
// message.
func TestInspectorFailsClosed(t *testing.T) {
	for name, srv := range map[string]*rex.Server{
		"other revision":         fakeControlUpstream(t, strings.Replace(fakeWelcome, "31", "30", 1), map[string]string{"session.list": `{"sessions":[]}`}),
		"no revision":            fakeControlUpstream(t, `{"type":"welcome","protocol":"rex.control.v1"}`, map[string]string{"session.list": `{"sessions":[]}`}),
		"no answer":              fakeControlUpstream(t, fakeWelcome, nil),
		"not a message":          fakeControlUpstream(t, fakeWelcome, map[string]string{"session.list": `{}},"x"`}),
		"error of another shape": fakeControlUpstream(t, fakeWelcome, map[string]string{"session.list": `null,"error":"none"`}),
	} {
		t.Run(name, func(t *testing.T) {
			si := &serverInspector{servers: map[string]*rex.Server{"a": srv}}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			ids, err := si.Sessions(ctx, "a")
			if err == nil || ids != nil {
				t.Fatalf("got %d sessions, %v", len(ids), err)
			}
			// It was reached, so it is not a host that is merely offline.
			if errors.Is(err, ErrUnreachable) {
				t.Errorf("error %q counts as unreachable", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("the query took %v", d)
			}
		})
	}
}

// Only a host prexy can't connect to counts as unreachable.
func TestInspectorUnreachable(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	addr := strings.TrimPrefix(gone.URL, "http://")
	gone.Close()
	for name, ep := range map[string]config.Endpoint{
		"nothing listens": {Scheme: "http", Host: addr},
		"no such socket":  {Scheme: "unix", Path: "/nonexistent/prexy-test.sock"},
		"command fails":   {Scheme: "exec", Command: []string{"sh", "-c", "echo 'ssh: connect to host devbox: timed out' >&2; exit 255"}},
		"not a Rex server": func() config.Endpoint {
			srv := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(srv.Close)
			return config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(srv.URL, "http://")}
		}(),
	} {
		si := &serverInspector{servers: map[string]*rex.Server{"a": rex.NewServer(ep)}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ids, err := si.Sessions(ctx, "a")
		cancel()
		if !errors.Is(err, ErrUnreachable) || ids != nil {
			t.Errorf("%s: %d sessions, %v; want ErrUnreachable", name, len(ids), err)
		}
	}
	// A host that hangs counts too, once the query's time is up.
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(func() { hang.CloseClientConnections(); hang.Close() })
	si := &serverInspector{servers: map[string]*rex.Server{"a": rex.NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(hang.URL, "http://")})}}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := si.Sessions(ctx, "a"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("hanging host: %v; want ErrUnreachable", err)
	}
}

// stallingUpstream is a Rex server, as prexy's own queries see it, that can
// stall: before it accepts a connection, before it answers session.list, and
// by never answering the close frame that follows the answer.
type stallingUpstream struct {
	mu          sync.Mutex
	sessions    []string
	acceptDelay time.Duration // before the WebSocket handshake is answered
	listDelay   time.Duration // before session.list is answered
	ignoreClose bool          // stop reading after the answer, so a close frame gets no reply
	dials       int
}

func (u *stallingUpstream) set(change func(u *stallingUpstream)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	change(u)
}

func (u *stallingUpstream) dialed() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.dials
}

func (u *stallingUpstream) server(t *testing.T) *rex.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.dials++
		acceptDelay, listDelay := u.acceptDelay, u.listDelay
		u.mu.Unlock()
		time.Sleep(acceptDelay)
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{rex.ControlSubprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		c.Read(ctx) // hello
		c.Write(ctx, websocket.MessageText, []byte(fakeWelcome))
		for {
			_, data, err := c.Read(ctx)
			var req rex.Message
			if err != nil || json.Unmarshal(data, &req) != nil {
				return
			}
			if req.Method != "session.list" {
				continue
			}
			time.Sleep(listDelay)
			u.mu.Lock()
			answer, ignoreClose := snapshotOf(u.sessions), u.ignoreClose
			u.mu.Unlock()
			c.Write(ctx, websocket.MessageText, []byte(`{"type":"response","id":"`+req.ID+`","seq":0,"payload":`+answer+`}`))
			if ignoreClose {
				<-ctx.Done()
				return
			}
		}
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return rex.NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(srv.URL, "http://")})
}

// stallingAuth is an Authorizer over host a, which may select sessions, and
// host b, each a stallingUpstream that prexy really connects to.
func stallingAuth(t *testing.T, a, b *stallingUpstream, bMayBeOffline bool) (*Authorizer, *config.Upstream) {
	t.Helper()
	ua := &config.Upstream{Name: "a", Permissions: []string{"session.select"}}
	ub := &config.Upstream{Name: "b", MayBeOffline: bMayBeOffline}
	si := &serverInspector{servers: map[string]*rex.Server{"a": a.server(t), "b": b.server(t)}}
	return NewAuthorizer([]*config.Upstream{ua, ub}, si), ua
}

func timedDecide(auth *Authorizer, up *config.Upstream, sessionID string) (Verdict, time.Duration) {
	start := time.Now()
	v := auth.Decide(context.Background(), up, selectSession(sessionID))
	return v, time.Since(start)
}

// Host a claims a session of host b, lists it at once, and never answers the
// close frame of prexy's query. Waiting for that answer once took the whole
// time of the decision, so that host b, online and quick, was never asked
// and counted as offline. Host b is asked, and the claim is refused: whether
// host b may be offline and was never listed, or was listed before it made
// the session.
func TestDecideRequesterIgnoringCloseDoesNotStarvePeers(t *testing.T) {
	for _, mayBeOffline := range []bool{true, false} {
		a := &stallingUpstream{sessions: []string{sessA}}
		b := &stallingUpstream{sessions: []string{sessB}}
		auth, ua := stallingAuth(t, a, b, mayBeOffline)
		if !mayBeOffline {
			// An earlier decision listed host b.
			if v, _ := timedDecide(auth, ua, sessA); !v.Allowed() || v.Peers != "b=live" {
				t.Fatalf("first decide: %+v", v)
			}
		}
		const made = "session:0193a1b2-0000-7000-8000-00000000beef"
		b.set(func(b *stallingUpstream) { b.sessions = append(b.sessions, made) })
		a.set(func(a *stallingUpstream) { a.sessions = append(a.sessions, made); a.ignoreClose = true })
		dials := b.dialed()
		v, d := timedDecide(auth, ua, made)
		if v.Allowed() || v.Code != codeRefused || v.Peers != "b=live" {
			t.Errorf("may be offline %v: %+v, want refused with host b asked", mayBeOffline, v)
		}
		if b.dialed() != dials+1 {
			t.Errorf("may be offline %v: host b was not asked", mayBeOffline)
		}
		if d > time.Second {
			t.Errorf("may be offline %v: the decision took %v, waiting for host a's goodbye", mayBeOffline, d.Round(time.Millisecond))
		}
	}
}

// The same claim with timing alone: host a holds back its own listing, to
// leave host b, which takes a while to connect to, too little of the
// decision's time. Within its own time host a changes nothing: host b still
// has all of its own. Past it, the decision is a refusal.
func TestDecideRequesterStallingListingDoesNotStarvePeers(t *testing.T) {
	const made = "session:0193a1b2-0000-7000-8000-00000000beef"
	// The real time limits, scaled down.
	const whole, own = 2 * time.Second, 800 * time.Millisecond
	for _, mayBeOffline := range []bool{true, false} {
		for _, listDelay := range []time.Duration{own - 400*time.Millisecond, whole - 150*time.Millisecond} {
			a := &stallingUpstream{sessions: []string{sessA}}
			b := &stallingUpstream{sessions: []string{sessB}, acceptDelay: 200 * time.Millisecond}
			auth, ua := stallingAuth(t, a, b, mayBeOffline)
			auth.decideTimeout, auth.ownTimeout, auth.peerTimeout = whole, own, own
			if !mayBeOffline {
				if v, _ := timedDecide(auth, ua, sessA); !v.Allowed() || v.Peers != "b=live" {
					t.Fatalf("first decide: %+v", v)
				}
			}
			b.set(func(b *stallingUpstream) { b.sessions = append(b.sessions, made) })
			a.set(func(a *stallingUpstream) { a.sessions = append(a.sessions, made); a.listDelay = listDelay })
			v, d := timedDecide(auth, ua, made)
			if v.Allowed() {
				t.Errorf("may be offline %v, host a lists after %v: allowed host b's session, peers %q", mayBeOffline, listDelay, v.Peers)
			}
			if listDelay < own && (v.Code != codeRefused || v.Peers != "b=live") {
				t.Errorf("may be offline %v, host a lists after %v: %+v, want refused with host b asked", mayBeOffline, listDelay, v)
			}
			if d > whole+time.Second {
				t.Errorf("may be offline %v, host a lists after %v: the decision took %v", mayBeOffline, listDelay, d.Round(time.Millisecond))
			}
		}
	}
}

// Another host that never answers the close frame of prexy's query does not
// hold up the decisions of the others.
func TestDecidePeerIgnoringCloseDoesNotStall(t *testing.T) {
	a := &stallingUpstream{sessions: []string{sessA}}
	b := &stallingUpstream{sessions: []string{sessB}, ignoreClose: true}
	auth, ua := stallingAuth(t, a, b, false)
	v, d := timedDecide(auth, ua, sessA)
	if !v.Allowed() || v.Peers != "b=live" {
		t.Fatalf("%+v, want allowed with host b asked", v)
	}
	if d > time.Second {
		t.Errorf("host b held the decision for %v", d.Round(time.Millisecond))
	}
}
