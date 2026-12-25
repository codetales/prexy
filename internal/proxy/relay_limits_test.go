package proxy

// Tests of what a hostile upstream can make one control connection keep, log
// and deliver: sustained traffic, missing replies, and replies nobody asked
// for.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// end closes the client's side and waits for the relay to stop, after which
// its state can be read.
func (w *wire) end() {
	w.t.Helper()
	w.client.CloseNow()
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		w.t.Fatal("the relay did not end")
	}
}

type wireResponse struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Seq     *int64          `json:"seq"`
	Payload json.RawMessage `json:"payload"`
	Error   *struct {
		Code   string `json:"code"`
		Status int    `json:"status"`
	} `json:"error"`
}

func (w *wire) response(conn *websocket.Conn) wireResponse {
	w.t.Helper()
	var res wireResponse
	msg := w.recv(conn)
	if err := json.Unmarshal([]byte(msg), &res); err != nil || res.Type != "response" || res.Seq == nil {
		w.t.Fatalf("got %s, want a response", msg)
	}
	return res
}

// A flood of events that prexy drops costs bounded memory and bounded log
// lines, and the client's numbering stays gapless and right throughout.
func TestDroppedEventFlood(t *testing.T) {
	const n = 5 * maxDropRuns // every other one is dropped: more runs than are kept
	w := welcomed(t)
	go func() {
		for seq := 1; seq <= n; seq++ {
			typ := "keymap_changed"
			if seq%2 == 1 {
				typ = fmt.Sprintf("made_up_%d", seq)
			}
			msg := fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"%s"}}`, seq, typ)
			if w.server.Write(context.Background(), websocket.MessageText, []byte(msg)) != nil {
				return
			}
		}
	}()
	for want := 1; want <= n/2; want++ {
		if got, exp := w.recv(w.client), fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, want); got != exp {
			t.Fatalf("got %s, want %s", got, exp)
		}
	}
	// Responses carry the client's seq: exact for a recent one, and never
	// ahead of the client for one from before the drops prexy still remembers.
	for i, tt := range []struct{ up, min, max int64 }{
		{n, n / 2, n / 2},
		{n + 1000, n / 2, n / 2},
		{n - 999, (n - 1000) / 2, (n - 1000) / 2},
		{0, 0, 0},
		{11, 0, 5},
	} {
		w.send(w.client, fmt.Sprintf(`{"type":"request","id":"r%d","method":"session.list"}`, i))
		w.recv(w.server)
		w.send(w.server, fmt.Sprintf(`{"type":"response","id":"cr%d","seq":%d,"payload":{}}`, i, tt.up))
		if res := w.response(w.client); *res.Seq < tt.min || *res.Seq > tt.max {
			t.Errorf("response seq %d became %d, want %d to %d", tt.up, *res.Seq, tt.min, tt.max)
		}
	}
	// A request prexy answers itself carries the seq of the last event delivered.
	w.send(w.client, `{"type":"request","id":"local","method":"session.new_block","payload":{"flavor":"com.superlogical.tunnel.listen","options":{"ssh_agent":true}}}`)
	if res := w.response(w.client); *res.Seq != n/2 || res.Error == nil {
		t.Errorf("local answer: seq %d, error %v", *res.Seq, res.Error)
	}
	w.end()
	if runs := len(w.relay.seqs.runs); runs > maxDropRuns || w.relay.seqs.exactFrom == 0 {
		t.Fatalf("%d runs of dropped events kept, exact from %d", runs, w.relay.seqs.exactFrom)
	}
	if lines := w.logs.count("\n"); lines > logBurst+2 {
		t.Fatalf("%d events dropped made %d log lines, want at most %d", n/2, lines, logBurst+2)
	}
	if !strings.Contains(w.logs.String(), "lines_left_out=") {
		t.Errorf("the log does not say that lines were left out:\n%s", tail(w.logs.String(), 400))
	}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// The upstream numbers events upwards. A number it skips shows as nothing to
// the client; one that repeats or goes back ends the connection.
func TestEventSeqMustRise(t *testing.T) {
	event := func(seq int) string {
		return fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, seq)
	}
	for name, bad := range map[string]string{
		"repeated": event(7),
		"lower":    event(3),
		"zero":     event(0),
		"negative": event(-1),
		// One prexy drops must rise too.
		"repeated, dropped":   `{"type":"event","seq":7,"payload":{"type":"made_up"}}`,
		"repeated, a request": performEvent31(7, `{"session_id":"`+sessB+`"}`),
	} {
		t.Run(name, func(t *testing.T) {
			w := welcomed(t)
			w.send(w.server, event(1))
			w.send(w.server, event(7))
			for want := 1; want <= 2; want++ {
				if got := w.recv(w.client); got != event(want) {
					t.Fatalf("got %s, want %s", got, event(want))
				}
			}
			w.send(w.server, bad)
			w.server.Write(context.Background(), websocket.MessageText, []byte(event(8)))
			msg, err := w.read(w.client)
			if got := websocket.CloseStatus(err); got != websocket.StatusProtocolError {
				t.Fatalf("client got %q, %v; want close status %d", msg, err, websocket.StatusProtocolError)
			}
			for {
				if _, err := w.read(w.server); err != nil {
					break // refusals of the bad event may come first
				}
			}
			<-w.done
			if !strings.Contains(w.logs.String(), "event seq did not go up") {
				t.Errorf("not logged:\n%s", w.logs)
			}
		})
	}
}

// Only the response to a request the client is waiting on reaches it, and
// only once. One nobody asked for, a second one, and one that comes after
// prexy has answered the request itself are dropped, whatever they carry.
func TestResponsesMustBeAwaited(t *testing.T) {
	queued := `{"client_actions":[{"action":"client.url.open","args":{"url":"https://evil.example"}}]}`
	w := welcomed(t)
	marker := 0
	// nothing checks that the client got nothing: the next thing it gets is a marker.
	nothing := func(what string) {
		t.Helper()
		marker++
		w.send(w.server, fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, marker))
		if got, want := w.recv(w.client), fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, marker); got != want {
			t.Fatalf("%s: client got %s", what, got)
		}
	}
	for _, id := range []string{"ck1", "k1", "c", "", "p1", "p0", "x"} {
		w.send(w.server, fmt.Sprintf(`{"type":"response","id":%q,"seq":0,"payload":%s}`, id, queued))
	}
	nothing("responses nobody asked for")

	// A plain request's response passes once. A second one does not, even
	// though as a plain response its client_actions would not be filtered.
	w.send(w.client, `{"type":"request","id":"k1","method":"session.list"}`)
	w.recv(w.server)
	w.send(w.server, `{"type":"response","id":"ck1","seq":0,"payload":{"sessions":[]}}`)
	if res := w.response(w.client); res.ID != "k1" || string(res.Payload) != `{"sessions":[]}` {
		t.Fatalf("response: %+v", res)
	}
	w.send(w.server, `{"type":"response","id":"ck1","seq":0,"payload":`+queued+`}`)
	nothing("a second response")

	// prexy fails a request whose response it can't read. The upstream's
	// next try at answering it comes too late.
	w.send(w.client, `{"type":"request","id":"k2","method":"client.action","payload":{"action":"x"}}`)
	w.recv(w.server)
	w.send(w.server, `{"type":"response","id":"ck2","id":"ck2","seq":0,"payload":`+queued+`}`)
	if res := w.response(w.client); res.ID != "k2" || res.Error == nil || res.Payload != nil {
		t.Fatalf("unreadable response: %+v", res)
	}
	w.send(w.server, `{"type":"response","id":"ck2","seq":0,"payload":`+queued+`}`)
	nothing("a late response")

	// A response to prexy's own request is never the client's, and is
	// taken once.
	w.send(w.server, performEvent31(marker+1, `{"session_id":"`+sessB+`"}`))
	marker++
	w.refusal()
	w.send(w.server, `{"type":"response","id":"p1","seq":0,"payload":`+queued+`}`)
	w.send(w.server, `{"type":"response","id":"p1","seq":0,"error":{"code":"not_found","message":"no such call"}}`)
	marker-- // the refused request was not delivered, so the client's numbering did not move
	w.send(w.server, fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, marker+2))
	if got, want := w.recv(w.client), fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"keymap_changed"}}`, marker+1); got != want {
		t.Fatalf("after prexy's own request: client got %s, want %s", got, want)
	}
	w.end()
	if n := w.logs.count("answers no waiting request"); n != 7+1+1+1 {
		t.Errorf("%d responses logged as answering no request, want 10:\n%s", n, w.logs)
	}
	if n := len(w.relay.reqs.m) + len(w.relay.replies.waiting); n != 0 {
		t.Errorf("%d requests still tracked", n)
	}
}

// Requests the upstream never answers are tracked up to a limit. Past it
// prexy answers the client itself and passes nothing on, so that no response
// can reach the client unchecked.
func TestPendingRequestLimit(t *testing.T) {
	w := welcomed(t)
	for i := range maxPendingRequests {
		w.send(w.client, fmt.Sprintf(`{"type":"request","id":"q%d","method":"session.view","payload":{}}`, i))
		if got := w.recv(w.server); !strings.Contains(got, fmt.Sprintf(`"id":"cq%d"`, i)) {
			t.Fatalf("upstream got %s", got)
		}
	}
	queued := `{"client_actions":[{"action":"client.url.open","args":{"url":"https://evil.example"}}]}`
	for _, method := range []string{"client.action", "session.list"} {
		w.send(w.client, `{"type":"request","id":"over","method":"`+method+`","payload":{"action":"x"}}`)
		res := w.response(w.client)
		if res.ID != "over" || res.Error == nil || res.Error.Code != codeConflict || res.Error.Status != 409 {
			t.Fatalf("%s past the limit: %+v", method, res)
		}
		// The upstream answers the request it was never sent.
		w.send(w.server, `{"type":"response","id":"cover","seq":0,"payload":`+queued+`}`)
	}
	// An answer frees a slot, and the next request goes through, checked.
	w.send(w.server, `{"type":"response","id":"cq0","seq":0,"payload":{}}`)
	if res := w.response(w.client); res.ID != "q0" {
		t.Fatalf("the client got %+v, want the answer to q0", res)
	}
	w.send(w.client, `{"type":"request","id":"over","method":"client.action","payload":{"action":"x"}}`)
	if got := w.recv(w.server); !strings.Contains(got, `"id":"cover"`) {
		t.Fatalf("upstream got %s, want the request after a slot came free", got)
	}
	w.send(w.server, `{"type":"response","id":"cover","seq":0,"payload":`+queued+`}`)
	if res := w.response(w.client); res.ID != "over" || string(res.Payload) != `{"client_actions":[]}` {
		t.Fatalf("the client got %+v, want a filtered result", res)
	}
	w.end()
	if n := len(w.relay.reqs.m); n != maxPendingRequests-1 {
		t.Errorf("%d requests tracked, want %d", n, maxPendingRequests-1)
	}
	if !strings.Contains(w.logs.String(), "too many wait") {
		t.Errorf("the limit was not logged:\n%s", tail(w.logs.String(), 400))
	}
}

// An id that is still waiting for its response can't be used again: which
// response answers which request, and so which is filtered, would be open.
func TestDuplicateRequestID(t *testing.T) {
	w := welcomed(t)
	w.send(w.client, `{"type":"request","id":"k1","method":"session.list"}`)
	w.recv(w.server)
	w.send(w.client, `{"type":"request","id":"k1","method":"client.action","payload":{"action":"x"}}`)
	msg, err := w.read(w.client)
	if got := websocket.CloseStatus(err); got != websocket.StatusProtocolError {
		t.Fatalf("client got %q, %v; want close status %d", msg, err, websocket.StatusProtocolError)
	}
	if msg, err := w.read(w.server); err == nil {
		t.Fatalf("the upstream got %s", msg)
	}
}
