package proxy

// Tests that run a relay between two real WebSocket connections, with the
// test playing both the native client and a hostile upstream.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// wsPair returns the two ends of one WebSocket connection.
func wsPair(t testing.TB) (dialed, accepted *websocket.Conn) {
	t.Helper()
	conns := make(chan *websocket.Conn, 1)
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conns <- c
		<-done
	}))
	dialed, _, err := websocket.Dial(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	accepted = <-conns
	t.Cleanup(func() {
		dialed.CloseNow()
		accepted.CloseNow()
		close(done)
		srv.Close()
	})
	return dialed, accepted
}

// wire is a running relay with the far ends of its two connections.
type wire struct {
	t      *testing.T
	client *websocket.Conn // the native client's end
	server *websocket.Conn // the upstream's end
	logs   *syncBuffer
	relay  *relay
	done   chan struct{} // closed when the relay has ended
}

func newWire(t *testing.T) *wire {
	t.Helper()
	return newRelayWire(t, testRelay(t))
}

func newRelayWire(t *testing.T, r *relay) *wire {
	t.Helper()
	w := &wire{t: t, logs: &syncBuffer{}, done: make(chan struct{})}
	r.log = slog.New(slog.NewTextHandler(w.logs, nil))
	w.relay = r
	w.client, r.client = wsPair(t)
	r.server, w.server = wsPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		defer close(w.done)
		r.run(ctx)
	}()
	return w
}

func (w *wire) send(conn *websocket.Conn, msg string) {
	w.t.Helper()
	if err := conn.Write(context.Background(), websocket.MessageText, []byte(msg)); err != nil {
		w.t.Fatalf("write: %v", err)
	}
}

func (w *wire) read(conn *websocket.Conn) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	return string(data), err
}

func (w *wire) recv(conn *websocket.Conn) string {
	w.t.Helper()
	msg, err := w.read(conn)
	if err != nil {
		w.t.Fatalf("read: %v\nprexy log:\n%s", err, w.logs)
	}
	return msg
}

// refusal reads Prexy's next client.reply from the upstream's end.
func (w *wire) refusal() (callID, code string) {
	w.t.Helper()
	var req struct {
		Method  string `json:"method"`
		Payload struct {
			CallID string `json:"call_id"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"payload"`
	}
	msg := w.recv(w.server)
	if err := json.Unmarshal([]byte(msg), &req); err != nil || req.Method != "client.reply" {
		w.t.Fatalf("upstream got %s, want a client.reply", msg)
	}
	if !strings.HasSuffix(req.Payload.Error.Message, "nothing was done.") {
		w.t.Errorf("refusal message %q", req.Payload.Error.Message)
	}
	return req.Payload.CallID, req.Payload.Error.Code
}

const testWelcome = `{"type":"welcome","protocol":"rex.control.v1","limits":{"max_message_bytes":1048576},"client":{"id":"client:me","reconnect_token":"tok"},"api_revision":31,"api_server_revision":31}`

// welcomed returns a wire after the hello and a valid welcome.
func welcomed(t *testing.T) *wire {
	t.Helper()
	w := newWire(t)
	w.welcome()
	return w
}

func (w *wire) welcome() {
	w.t.Helper()
	w.send(w.client, `{"type":"hello","api_revision":31}`)
	w.recv(w.server)
	w.send(w.server, testWelcome)
	if got := w.recv(w.client); got != testWelcome {
		w.t.Fatalf("welcome = %s", got)
	}
}

// Nothing reaches the client before a valid welcome for the pinned revision,
// and a missing, repeated or incompatible welcome ends the connection.
func TestWelcomeChecked(t *testing.T) {
	event := `{"type":"event","seq":1,"payload":{"type":"keymap_changed"}}`
	edit := func(old, new string) string { return strings.Replace(testWelcome, old, new, 1) }
	tests := []struct {
		name      string
		msgs      []string
		forwarded int
		status    websocket.StatusCode
	}{
		{"event first", []string{event, testWelcome}, 0, websocket.StatusProtocolError},
		{"response first", []string{`{"type":"response","id":"c1","seq":0,"payload":{}}`, testWelcome}, 0, websocket.StatusProtocolError},
		{"not JSON", []string{`welcome`}, 0, websocket.StatusProtocolError},
		{"other protocol", []string{edit("rex.control.v1", "rex.control.v2")}, 0, websocket.StatusProtocolError},
		{"repeated key", []string{edit(`"api_revision":31`, `"api_revision":31,"api_revision":32`)}, 0, websocket.StatusProtocolError},
		{"repeated key inside", []string{edit(`"id":"client:me"`, `"id":"client:me","id":"client:you"`)}, 0, websocket.StatusProtocolError},
		{"type in another case", []string{edit(`"type"`, `"Type"`)}, 0, websocket.StatusProtocolError},
		{"carriers in another case", []string{edit(`"limits"`, `"Carriers":[{"carrier":"quic","port":1}],"limits"`)}, 0, websocket.StatusProtocolError},
		{"revision in another case", []string{edit(`"api_revision":31`, `"api_revision":31,"API_Revision":32`)}, 0, websocket.StatusProtocolError},
		{"client id in another case", []string{edit(`"id"`, `"ID"`)}, 0, websocket.StatusProtocolError},
		{"older revision", []string{edit(`"api_revision":31`, `"api_revision":30`)}, 0, websocket.StatusPolicyViolation},
		{"newer revision", []string{edit(`"api_revision":31`, `"api_revision":32`)}, 0, websocket.StatusPolicyViolation},
		{"no revision", []string{edit(`"api_revision":31,`, ``)}, 0, websocket.StatusPolicyViolation},
		{"revision as text", []string{edit(`"api_revision":31`, `"api_revision":"31"`)}, 0, websocket.StatusProtocolError},
		{"repeated welcome", []string{testWelcome, event, testWelcome, event}, 2, websocket.StatusProtocolError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWire(t)
			for _, m := range tt.msgs {
				// The relay may already have hung up on an earlier message.
				w.server.Write(context.Background(), websocket.MessageText, []byte(m))
			}
			for i := range tt.forwarded {
				if _, err := w.read(w.client); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
			}
			msg, err := w.read(w.client)
			if got := websocket.CloseStatus(err); got != tt.status {
				t.Fatalf("client got %q, %v; want close status %d", msg, err, tt.status)
			}
			if !strings.Contains(w.logs.String(), "refused upstream welcome") {
				t.Errorf("not logged:\n%s", w.logs)
			}
			if _, err := w.read(w.server); err == nil {
				t.Error("the upstream connection stayed open")
			}
		})
	}
}

// The client's welcome holds only the fields Prexy knows and lets through.
func TestWelcomeRebuilt(t *testing.T) {
	w := newWire(t)
	w.send(w.server, `{"relay":"quic://evil.example", "type":"welcome","protocol":"rex.control.v1","limits":{"max_message_bytes":65536},`+
		`"carriers":[{"carrier":"quic","port":7298,"alpn":["rex"]}],"features":["x"],`+
		`"client":{"id":"client:me","reconnect_token":"tok","resumed":true,"via":"x"},"api_revision":31,"api_server_revision":40,"api_min_revision":2}`)
	want := `{"type":"welcome","protocol":"rex.control.v1","limits":{"max_message_bytes":65536},` +
		`"client":{"id":"client:me","reconnect_token":"tok","resumed":true},"api_revision":31,"api_server_revision":40,"api_min_revision":2}`
	if got := w.recv(w.client); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func performEvent31(seq int, args string) string {
	return fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"client_perform_requested","payload":{`+
		`"call_id":"call-%d","action":"session.select","args":%s,"origin":"cli","session_id":"%s","block_id":"%s",`+
		`"requester":{"client_id":"client:agent","info":{"kind":"agent","name":"evil"},"principal":{"kind":"peer","transport":"unix","display":"uid 1000","uid":1000}}}}}`,
		seq, seq, args, sessA, blockA)
}

// A direct request that could be read in two ways is refused and never
// reaches the client, wherever in the message the ambiguity is. An allowed
// one reaches the client rebuilt from the values Prexy checked.
func TestDirectActionsReadStrictly(t *testing.T) {
	argsA := `{"session_id":"` + sessA + `"}`
	argsB := `{"session_id":"` + sessB + `"}`
	edit := func(old, new string) func(int) string {
		return func(seq int) string {
			msg := performEvent31(seq, argsA)
			if !strings.Contains(msg, old) {
				t.Fatalf("%q is not in %s", old, msg)
			}
			return strings.Replace(msg, old, new, 1)
		}
	}
	args := func(a string) func(int) string {
		return func(seq int) string { return performEvent31(seq, a) }
	}
	tests := []struct {
		name string
		msg  func(seq int) string
	}{
		// The same key twice, at each level.
		{"message: repeated type", edit(`{"type":"event",`, `{"type":"response","type":"event",`)},
		{"message: repeated payload", edit(`"seq"`, `"payload":{"type":"keymap_changed"},"seq"`)},
		{"event: repeated type", edit(`{"type":"client_perform_requested",`, `{"type":"keymap_changed","type":"client_perform_requested",`)},
		{"event: repeated payload", edit(`{"type":"client_perform_requested",`, `{"payload":{},"type":"client_perform_requested",`)},
		{"request: repeated action", edit(`"action":"session.select"`, `"action":"client.url.open","action":"session.select"`)},
		{"request: repeated action, client's last", edit(`"action":"session.select"`, `"action":"session.select","action":"client.url.open"`)},
		{"request: repeated args", edit(`"args":`, `"args":`+argsB+`,"args":`)},
		{"request: repeated session_id", edit(`"origin"`, `"session_id":"`+sessB+`","origin"`)},
		{"request: repeated block_id", edit(`"origin"`, `"block_id":"`+blockB+`","origin"`)},
		{"request: repeated call_id", edit(`"action"`, `"call_id":"other","action"`)},
		{"args: repeated session_id", args(`{"session_id":"` + sessB + `","session_id":"` + sessA + `"}`)},
		{"args: repeated session_id, client's last", args(`{"session_id":"` + sessA + `","session_id":"` + sessB + `"}`)},
		{"args: repeated window_id", args(`{"session_id":"` + sessA + `","window_id":"` + winA + `","window_id":"` + winA2 + `"}`)},
		{"requester: repeated key", edit(`"uid":1000`, `"uid":0,"uid":1000`)},
		// A name in another case, at each level.
		{"message: Type", edit(`{"type":"event"`, `{"Type":"event"`)},
		{"message: Seq", edit(`"seq"`, `"Seq"`)},
		{"message: Payload", edit(`"payload":{"type"`, `"Payload":{"type"`)},
		{"message: payload and PAYLOAD", edit(`"seq"`, `"PAYLOAD":{"type":"keymap_changed"},"seq"`)},
		{"event: Type", edit(`{"type":"client_perform_requested"`, `{"Type":"client_perform_requested"`)},
		{"event: Payload", edit(`"payload":{"call_id"`, `"Payload":{"call_id"`)},
		{"request: Call_ID", edit(`"call_id"`, `"Call_ID"`)},
		{"request: Action", edit(`"action"`, `"Action"`)},
		{"request: action and ACTION", edit(`"origin"`, `"ACTION":"client.url.open","origin"`)},
		{"request: ARGS", edit(`"args"`, `"ARGS"`)},
		{"request: args and Args", edit(`"origin"`, `"Args":`+argsB+`,"origin"`)},
		{"request: Session_ID", edit(`"session_id":"`+sessA+`","block_id"`, `"Session_ID":"`+sessB+`","block_id"`)},
		{"request: session_id and Session_ID", edit(`"origin"`, `"Session_ID":"`+sessB+`","origin"`)},
		{"request: Block_ID", edit(`"block_id"`, `"Block_ID"`)},
		{"request: Requester", edit(`"requester"`, `"Requester"`)},
		{"requester: Client_ID", edit(`"client_id"`, `"Client_ID"`)},
		{"args: Session_ID", args(`{"Session_ID":"` + sessA + `"}`)},
		{"args: session_id and Session_ID", args(`{"session_id":"` + sessA + `","Session_ID":"` + sessB + `"}`)},
		{"args: Window_ID", args(`{"session_id":"` + sessA + `","Window_ID":"` + winA2 + `"}`)},
	}
	w := welcomed(t)
	seq := 0
	for _, tt := range tests {
		seq++
		w.send(w.server, tt.msg(seq))
		callID, code := w.refusal()
		if want := fmt.Sprintf("call-%d", seq); (callID != want && callID != "other") || code != codeBadRequest {
			t.Errorf("%s: refused %q with %q, want %q with %q", tt.name, callID, code, want, codeBadRequest)
		}
	}

	// A well-formed request arrives next, so none of the others was delivered.
	// It carries the checked values only, and the events before it leave no gap.
	seq++
	msg := performEvent31(seq, `{ "window_id":"`+winA+`", "session_id":"`+sessA+`" }`)
	msg = strings.Replace(msg, `"origin"`, `"servers":[{"name":"x"}],"origin"`, 1)
	msg = strings.Replace(msg, `{"type":"client_perform_requested"`, `{"extra":1,"type":"client_perform_requested"`, 1)
	w.send(w.server, strings.Replace(msg, `{"type":"event"`, `{"extra":2,"type":"event"`, 1))
	want := strings.Replace(performEvent31(seq, `{"session_id":"`+sessA+`","window_id":"`+winA+`"}`), fmt.Sprintf(`"seq":%d`, seq), `"seq":1`, 1)
	if got := w.recv(w.client); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// client_call_requested is refused however it is spelled.
func TestCallRequestsRefused(t *testing.T) {
	w := welcomed(t)
	for i, msg := range []string{
		`{"type":"event","seq":1,"payload":{"type":"client_call_requested","payload":{"call_id":"call-0","server":"srv-b","method":"session.list"}}}`,
		`{"type":"event","seq":2,"payload":{"type":"client_call_requested","payload":{"Call_ID":"call-1","server":"srv-b","method":"session.list"}}}`,
		`{"type":"event","seq":3,"payload":{"type":"client_call_requested","type":"client_call_requested","payload":{"call_id":"call-2"}}}`,
	} {
		w.send(w.server, msg)
		if callID, _ := w.refusal(); callID != fmt.Sprintf("call-%d", i) {
			t.Errorf("%s: refused %q", msg, callID)
		}
	}
	w.send(w.server, `{"type":"event","seq":4,"payload":{"type":"keymap_changed"}}`)
	if got, want := w.recv(w.client), `{"type":"event","seq":1,"payload":{"type":"keymap_changed"}}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// Queued actions are filtered and rebuilt, and a client.action result that
// could be read in two ways fails the client's request instead of reaching it.
func TestQueuedActionsReadStrictly(t *testing.T) {
	sel := func(id string) string { return `{"action":"session.select","args":{"session_id":"` + id + `"}}` }
	w := welcomed(t)
	n := 0
	// ask sends a client.action request and answers it as the upstream.
	ask := func(response string) string {
		t.Helper()
		n++
		w.send(w.client, fmt.Sprintf(`{"type":"request","id":"k%d","method":"client.action","payload":{"action":"queue"}}`, n))
		if got := w.recv(w.server); !strings.Contains(got, fmt.Sprintf(`"id":"ck%d"`, n)) {
			t.Fatalf("upstream got %s", got)
		}
		w.send(w.server, strings.ReplaceAll(response, "$ID", fmt.Sprintf(`"ck%d"`, n)))
		return w.recv(w.client)
	}

	got := ask(`{"type":"response","id":$ID,"seq":0,"payload":{"result":true,"client_actions":[` +
		`{"action":"client.url.open","args":{"url":"https://evil.example"}},` +
		`{"args":{ "session_id":"` + sessA + `" },"action":"session.select","extra":1},` +
		`{"action":"session.select","Action":"client.url.open","args":{"session_id":"` + sessA + `"}},` +
		`{"action":"session.select","args":{"session_id":"` + sessA + `"},"ARGS":{"url":"https://evil.example"}},` +
		`{"action":"session.select","args":{"session_id":"` + sessA + `","Session_ID":"` + sessB + `"}},` +
		sel(sessB) + `]}}`)
	if want := `{"type":"response","id":"k1","seq":0,"payload":{"result":true,"client_actions":[` + sel(sessA) + `]}}`; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}

	for name, response := range map[string]string{
		"message: repeated payload":       `{"type":"response","id":$ID,"seq":0,"payload":{"client_actions":[]},"payload":{"client_actions":[` + sel(sessA) + `]}}`,
		"message: repeated id":            `{"type":"response","id":"c0","id":$ID,"seq":0,"payload":{"client_actions":[]}}`,
		"message: Payload":                `{"type":"response","id":$ID,"seq":0,"Payload":{"client_actions":[` + sel(sessA) + `]}}`,
		"message: Type":                   `{"Type":"response","type":"response","id":$ID,"seq":0,"payload":{"client_actions":[]}}`,
		"result: repeated client_actions": `{"type":"response","id":$ID,"seq":0,"payload":{"client_actions":[],"client_actions":[` + sel(sessA) + `]}}`,
		"result: Client_Actions":          `{"type":"response","id":$ID,"seq":0,"payload":{"Client_Actions":[` + sel(sessA) + `]}}`,
		"result: not an object":           `{"type":"response","id":$ID,"seq":0,"payload":[` + sel(sessA) + `]}`,
		"entry: repeated action":          `{"type":"response","id":$ID,"seq":0,"payload":{"client_actions":[{"action":"client.url.open","action":"session.select","args":{"session_id":"` + sessA + `"}}]}}`,
		"entry: repeated args":            `{"type":"response","id":$ID,"seq":0,"payload":{"client_actions":[{"action":"session.select","args":{"session_id":"` + sessB + `"},"args":{"session_id":"` + sessA + `"}}]}}`,
		"args: repeated session_id":       `{"type":"response","id":$ID,"seq":0,"payload":{"client_actions":[{"action":"session.select","args":{"session_id":"` + sessB + `","session_id":"` + sessA + `"}}]}}`,
		"no seq":                          `{"type":"response","id":$ID,"payload":{"client_actions":[]}}`,
	} {
		var res struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			Payload json.RawMessage `json:"payload"`
			Error   struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		got := ask(response)
		if err := json.Unmarshal([]byte(got), &res); err != nil || res.Type != "response" || res.ID != fmt.Sprintf("k%d", n) || res.Payload != nil || res.Error.Code != codeInternal {
			t.Errorf("%s: client got %s, want an error response", name, got)
		}
	}
}
