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

// fakeControlUpstream is a Rex server as Prexy's own queries see it: after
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

// Every answer to one of Prexy's queries is taken whole or not at all: a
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
			// It was reached, so it is not an upstream that is merely offline.
			if errors.Is(err, ErrUnreachable) {
				t.Errorf("error %q counts as unreachable", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("the query took %v", d)
			}
		})
	}
}

// Only an upstream Prexy can't connect to counts as unreachable.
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
	// An upstream that hangs counts too, once the query's time is up.
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(func() { hang.CloseClientConnections(); hang.Close() })
	si := &serverInspector{servers: map[string]*rex.Server{"a": rex.NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(hang.URL, "http://")})}}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := si.Sessions(ctx, "a"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("hanging upstream: %v; want ErrUnreachable", err)
	}
}

// stallingUpstream is a Rex server, as Prexy's own queries see it, that can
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

// stallingAuth is an Authorizer over upstream a, which may select sessions and
// is a stallingUpstream that Prexy really connects to.
func stallingAuth(t *testing.T, a *stallingUpstream) (*Authorizer, *config.Upstream) {
	t.Helper()
	ua := &config.Upstream{Name: "a", Permissions: []string{"session.select"}}
	si := &serverInspector{servers: map[string]*rex.Server{"a": a.server(t)}}
	return NewAuthorizer(si), ua
}

func timedDecide(auth *Authorizer, up *config.Upstream, sessionID string) (Verdict, time.Duration) {
	start := time.Now()
	v := auth.Decide(context.Background(), up, selectSession(sessionID))
	return v, time.Since(start)
}

// An upstream that lists its sessions at once and never answers the close frame
// of Prexy's query does not hold up its decision: Prexy doesn't wait for
// the goodbye.
func TestDecideRequesterIgnoringCloseDoesNotStall(t *testing.T) {
	a := &stallingUpstream{sessions: []string{sessA}, ignoreClose: true}
	auth, ua := stallingAuth(t, a)
	v, d := timedDecide(auth, ua, sessA)
	if !v.Allowed() {
		t.Fatalf("%+v, want allowed", v)
	}
	if d > time.Second {
		t.Errorf("the decision took %v, waiting for upstream a's goodbye", d.Round(time.Millisecond))
	}
}

// An upstream that holds back its listing is refused once its time for it is up,
// and the decision ends then.
func TestDecideRequesterStallingListingIsRefused(t *testing.T) {
	// The real time limits, scaled down.
	const whole, own = 2 * time.Second, 800 * time.Millisecond
	for _, tt := range []struct {
		listDelay time.Duration
		allowed   bool
	}{{own - 400*time.Millisecond, true}, {whole - 150*time.Millisecond, false}} {
		a := &stallingUpstream{sessions: []string{sessA}, listDelay: tt.listDelay}
		auth, ua := stallingAuth(t, a)
		auth.decideTimeout, auth.ownTimeout = whole, own
		v, d := timedDecide(auth, ua, sessA)
		if v.Allowed() != tt.allowed {
			t.Errorf("upstream a lists after %v: %+v, want allowed %v", tt.listDelay, v, tt.allowed)
		}
		if d > own+time.Second {
			t.Errorf("upstream a lists after %v: the decision took %v", tt.listDelay, d.Round(time.Millisecond))
		}
	}
}
