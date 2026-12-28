package proxy

// Fuzz tests of the code that reads what an upstream sends. Each checks what
// Prexy accepted or passed on with a second reader written for the test, which
// shares no code with the one under test.
//
// Run one with: go test -fuzz=FuzzFromServer -fuzztime=30s ./internal/proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// scanner is the test's own JSON reader. It reads JSON that json.Valid
// accepted, and reports the first object that has a key twice. Keys are
// compared after their escapes are resolved, byte for byte.
type scanner struct {
	data  []byte
	pos   int
	depth int // deepest nesting seen
	dup   string
	found bool
}

func (s *scanner) ws() {
	for s.pos < len(s.data) && strings.IndexByte(" \t\r\n", s.data[s.pos]) >= 0 {
		s.pos++
	}
}

// str reads a string literal and returns it with its escapes resolved.
func (s *scanner) str() string {
	var out []byte
	s.pos++ // the opening quote
	for s.data[s.pos] != '"' {
		c := s.data[s.pos]
		s.pos++
		if c != '\\' {
			out = append(out, c)
			continue
		}
		c = s.data[s.pos]
		s.pos++
		switch c {
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r := s.hex4()
			if r >= 0xD800 && r < 0xDC00 && s.pos+6 <= len(s.data) && s.data[s.pos] == '\\' && s.data[s.pos+1] == 'u' {
				save := s.pos
				s.pos += 2
				if lo := s.hex4(); lo >= 0xDC00 && lo < 0xE000 {
					r = 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00)
				} else {
					s.pos = save
				}
			}
			out = utf8.AppendRune(out, r)
		default: // a quote, a backslash or a slash
			out = append(out, c)
		}
	}
	s.pos++ // the closing quote
	return string(out)
}

func (s *scanner) hex4() rune {
	var r rune
	for _, c := range s.data[s.pos : s.pos+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		default:
			r |= rune(c-'A') + 10
		}
	}
	s.pos += 4
	return r
}

func (s *scanner) value(depth int) {
	s.depth = max(s.depth, depth)
	s.ws()
	switch s.data[s.pos] {
	case '{':
		s.pos++
		seen := map[string]bool{}
		for s.ws(); s.data[s.pos] != '}'; s.ws() {
			if s.data[s.pos] == ',' {
				s.pos++
				s.ws()
			}
			key := s.str()
			if seen[key] && !s.found {
				s.dup, s.found = key, true
			}
			seen[key] = true
			s.ws()
			s.pos++ // the colon
			s.value(depth + 1)
		}
		s.pos++
	case '[':
		s.pos++
		for s.ws(); s.data[s.pos] != ']'; s.ws() {
			if s.data[s.pos] == ',' {
				s.pos++
			}
			s.value(depth + 1)
		}
		s.pos++
	case '"':
		s.str()
	default: // a number, true, false or null
		for s.pos < len(s.data) && strings.IndexByte(",]} \t\r\n", s.data[s.pos]) < 0 {
			s.pos++
		}
	}
}

// repeatedKey returns a key that some object in valid JSON has twice, and the
// depth of its nesting.
func repeatedKey(data []byte) (key string, found bool, depth int) {
	s := &scanner{data: data}
	s.value(0)
	return s.dup, s.found, s.depth
}

// object reads data leniently as an object. field returns the value of name,
// failing the test if the object has it under any other spelling as well or
// instead: Prexy must not pass such an object on where it matters.
func object(t *testing.T, what string, data []byte) map[string]json.RawMessage {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatalf("%s is not an object: %v: %s", what, err, data)
	}
	return obj
}

func field(t *testing.T, what string, obj map[string]json.RawMessage, name string) json.RawMessage {
	t.Helper()
	for key := range obj {
		if key != name && strings.EqualFold(key, name) {
			t.Fatalf("%s has %q as %q", what, name, key)
		}
	}
	return obj[name]
}

func text(t *testing.T, what string, raw json.RawMessage) string {
	t.Helper()
	if raw == nil {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("%s is not a string: %s", what, raw)
	}
	return s
}

// onlyKeys fails the test unless obj has no keys but those named.
func onlyKeys(t *testing.T, what string, obj map[string]json.RawMessage, names ...string) {
	t.Helper()
	for key := range obj {
		ok := false
		for _, n := range names {
			ok = ok || key == n
		}
		if !ok {
			t.Fatalf("%s has the key %q", what, key)
		}
	}
}

// checkSelectArgs fails the test unless args are arguments of session.select
// that the test's Authorizer allows upstream a: exactly a session of upstream a's
// that is not upstream b's, and at most a window of that session.
func checkSelectArgs(t *testing.T, args json.RawMessage) {
	t.Helper()
	if _, dup, _ := repeatedKey(args); dup {
		t.Fatalf("arguments repeat a key: %s", args)
	}
	obj := object(t, "arguments", args)
	onlyKeys(t, "arguments", obj, "session_id", "window_id")
	sid := text(t, "session_id", obj["session_id"])
	if sid != sessA && sid != sessA2 {
		t.Fatalf("session %q is not one of upstream a's alone", sid)
	}
	if wid, ok := obj["window_id"]; ok {
		if w := text(t, "window_id", wid); (sid == sessA && w != winA) || (sid == sessA2 && w != winA2) {
			t.Fatalf("window %q is not in session %q", w, sid)
		}
	}
}

// sameArgs fails the test unless the arguments Prexy passed on say what the
// upstream's said, read by the test's own means.
func sameArgs(t *testing.T, out, in json.RawMessage) {
	t.Helper()
	var a, b map[string]any
	if err := json.Unmarshal(out, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(in, &b); err != nil {
		t.Fatalf("allowed arguments that are not an object: %s", in)
	}
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("arguments changed from %s to %s", in, out)
	}
}

// checkForwardedEvent fails the test unless an event Prexy passed to the
// client is of a type on the allow lists, or a request for an action that the
// test's Authorizer allows.
func checkForwardedEvent(t *testing.T, payload json.RawMessage) {
	t.Helper()
	ev := object(t, "event", payload)
	typ := text(t, "type", field(t, "event", ev, "type"))
	inner := field(t, "event", ev, "payload")
	switch {
	case typ == "client_perform_requested":
		req := object(t, "request", inner)
		onlyKeys(t, "request", req, "call_id", "action", "args", "origin", "session_id", "block_id", "requester")
		if action := text(t, "action", req["action"]); action != "session.select" {
			t.Fatalf("passed on a request for %q", action)
		}
		checkSelectArgs(t, req["args"])
	case typ == "session_event":
		se := object(t, "session event", field(t, "session event", object(t, "session_event", inner), "event"))
		st := text(t, "type", field(t, "session event", se, "type"))
		switch {
		case st == "block_event":
			be := object(t, "block event", field(t, "session event", se, "payload"))
			if name := text(t, "name", field(t, "block event", be, "name")); !forwardBlockEvents[name] {
				t.Fatalf("passed on the block event %q", name)
			}
		case st != "block_owner_changed" && !forwardSessionEvents[st]:
			t.Fatalf("passed on the session event %q", st)
		}
	case !forwardServerEvents[typ]:
		t.Fatalf("passed on the event %q", typ)
	}
}

// checkActionResult fails the test unless a client.action result Prexy
// passed on holds only client actions the test's Authorizer allows.
func checkActionResult(t *testing.T, payload json.RawMessage) {
	t.Helper()
	if _, dup, _ := repeatedKey(payload); dup {
		t.Fatalf("result repeats a key: %s", payload)
	}
	res := object(t, "result", payload)
	onlyKeys(t, "result", res, "result", "client_actions", "ordered_after")
	var queued []json.RawMessage
	if err := json.Unmarshal(res["client_actions"], &queued); err != nil || queued == nil {
		t.Fatalf("client_actions is not a list: %s", payload)
	}
	for _, q := range queued {
		entry := object(t, "queued action", q)
		onlyKeys(t, "queued action", entry, "action", "args")
		if action := text(t, "action", entry["action"]); action != "session.select" {
			t.Fatalf("passed on the queued action %q", action)
		}
		checkSelectArgs(t, entry["args"])
	}
}

// fuzzRelay returns a relay as for upstream a of newTestAuth, whose refusals go to
// an upstream that reads and forgets them.
func fuzzRelay(f *testing.F) func(t *testing.T) *relay {
	near, far := wsPair(f)
	go func() {
		for {
			if _, _, err := far.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	return func(t *testing.T) *relay {
		r := testRelay(t)
		r.server = near
		r.clientID.Store("client:me")
		return r
	}
}

func seedEvents(f *testing.F) []string {
	se := func(typ, payload string) string {
		return `{"type":"session_event","payload":{"session_id":"s","event":{"type":"` + typ + `","payload":` + payload + `}}}`
	}
	seeds := []string{
		`{"type":"client_call_requested","payload":{"call_id":"call-0","server":"srv-b","method":"session.list"}}`,
		`{"type":"keymap_changed"}`, `{"type":"some_new_event"}`, `{"type":""}`, `[]`,
		`{"Type":"keymap_changed"}`, `{"type":"keymap_changed","Payload":{}}`,
		`{"type":"keymap_changed","type":"client_perform_requested"}`,
		se("window_created", `{}`), se("mystery", `{}`), se("block_owner_changed", `{"block_id":"b","owner":"client:me"}`),
		se("block_event", `{"block_id":"b","creator_name":"com.superlogical.terminal","name":"bell"}`),
		se("block_event", `{"block_id":"b","creator_name":"com.superlogical.tunnel","name":"connection_requested","payload":{"ref":"conn:X","client":"client:me"}}`),
		se("block_event", `{"block_id":"b","creator_name":"c","name":"bell","Name":"connection_requested"}`),
		`{"type":"session_event","payload":{"session_id":"s","Event":{"type":"window_created","payload":{}}}}`,
	}
	for typ := range forwardServerEvents {
		seeds = append(seeds, `{"type":"`+typ+`","payload":{}}`)
	}
	for _, args := range []string{
		`{"session_id":"` + sessA + `"}`, `{ "window_id":"` + winA + `", "session_id":"` + sessA + `" }`,
		`{"session_id":"` + sessB + `"}`, `{"session_id":"` + sessA + `","session_id":"` + sessB + `"}`,
		`{"session_id":"` + sessA + `","Session_ID":"` + sessB + `"}`, `{"session_id":"session:0193a1b2-0000-7000-8000-00000000000a"}`,
		`null`, `[1]`, `{"session_id":5}`,
	} {
		var msg struct {
			Payload json.RawMessage `json:"payload"`
		}
		json.Unmarshal([]byte(performEvent31(1, args)), &msg)
		seeds = append(seeds, string(msg.Payload))
	}
	for _, args := range []string{
		`{"url":"https://github.com/login/device?code=test"}`,
		`{"url":"http://2130706433:5173/"}`,
		`{"url":"https://one.example","url":"https://two.example"}`,
		`{"Url":"https://one.example"}`,
	} {
		seeds = append(seeds, `{"type":"client_perform_requested","payload":{"call_id":"open","action":"client.url.open","args":`+args+`}}`)
	}
	// Requests for a few of Rex.app's own actions, from its registry.
	b, err := os.ReadFile("testdata/rev31/rexapp_actions.json")
	if err != nil {
		f.Fatal(err)
	}
	var registry struct {
		Actions []struct {
			Name string `json:"name"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(b, &registry); err != nil || len(registry.Actions) == 0 {
		f.Fatalf("testdata/rev31/rexapp_actions.json: %v", err)
	}
	for i := 0; i < len(registry.Actions); i += 40 {
		seeds = append(seeds, `{"type":"client_perform_requested","payload":{"call_id":"c","action":"`+registry.Actions[i].Name+`","args":{"url":"https://evil.example"},"requester":{}}}`)
	}
	return seeds
}

func seedActionResults() []string {
	sel := func(id string) string { return `{"action":"session.select","args":{"session_id":"` + id + `"}}` }
	return []string{
		`{"result":{"x":1},"ordered_after":"ckey-41","extra":true,"client_actions":[` +
			`{"action":"client.url.open","args":{"url":"https://evil.example"}},` +
			`{"action":"session.select","args":{"window_id":"` + winA + `","session_id":"` + sessA + `"},"extra":1},` +
			sel(sessB) + `,{"action":"pane.paste"},"junk",` +
			`{"Action":"session.select","args":{"session_id":"` + sessA + `"}},` +
			`{"action":"session.select","args":{"session_id":"` + sessA + `"},"Args":{"session_id":"` + sessB + `"}},` +
			sel(sessA2) + `]}`,
		`{"result":true}`, `{"client_actions":[]}`, `[` + sel(sessA) + `]`,
		`{"client_actions":[{"action":"client.url.open","args":{"url":"https://one.example","url":"https://two.example"}}]}`,
		`{"client_actions":[{"action":"client.url.open","args":{"Url":"https://one.example"}}]}`,
		`{"client_actions":{"action":"client.url.open"}}`,
		`{"Client_Actions":[{"action":"client.url.open"}]}`,
		`{"client_actions":[],"CLIENT_ACTIONS":[{"action":"client.url.open"}]}`,
		`{"client_actions":[` + sel(sessA) + `,` + sel(sessA) + `],"ordered_after":"c1"}`,
		`{"client_actions":[{"action":"session.select","args":{"session_id":"` + sessB + `","session_id":"` + sessA + `"}}]}`,
	}
}

// uniqueKeys accepts exactly the valid JSON in which the test's own reader
// finds no repeated key, and decodeMessage accepts no more than that.
func FuzzStrictJSON(f *testing.F) {
	for _, seed := range []string{
		`{}`, `null`, `[1,"a",{"a":1},{"a":2}]`, `{"a":{"a":{"a":1}},"b":[{"a":1}]}`, `{"a":1,"A":2}`,
		`{"a":1,"a":2}`, `{"a":1,"a":2}`, `{"":1,"":2}`, `{"x":[0,{"y":{"a":1,"a":2}}]}`,
		`{"a":1} {"a":2}`, `{"a":1,}`, `{"a" 1}`, ``, `{"😀":1,"😀":2}`, `{"\ud800":1,"\udc00":2}`,
		`{"a\u0000":1,"a":2}`, `{"type":"event","seq":1,"payload":{"type":"keymap_changed"}}`,
		`{"Type":"x"}`, `{"type":"x","TYPE":"y"}`, testWelcome, performEvent31(1, `{"session_id":"`+sessA+`"}`),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		err := uniqueKeys(data)
		var m serverMessage
		derr := decodeMessage(data, &m)
		if !json.Valid(data) {
			if err == nil || derr == nil {
				t.Fatalf("accepted JSON that is not valid: %q", data)
			}
			return
		}
		key, dup, depth := repeatedKey(data)
		if dup && (err == nil || derr == nil) {
			t.Fatalf("accepted JSON that repeats the key %q: %q", key, data)
		}
		// Go's decoder also takes for equal the keys that differ only in
		// bytes that are not valid UTF-8, which it replaces. Refusing those
		// is right, so only clean keys must be accepted.
		if !dup && err != nil && depth <= maxJSONDepth && utf8.Valid(data) && !bytes.Contains(data, []byte(`\u`)) {
			t.Fatalf("refused JSON without a repeated key: %v: %q", err, data)
		}
		if derr != nil {
			return
		}
		// What decodeMessage read is what the message says under exactly
		// these names, and it has them under no other spelling.
		obj := object(t, "message", data)
		for name, got := range map[string]string{"type": m.Type, "id": m.ID} {
			if want := text(t, name, field(t, "message", obj, name)); got != want {
				t.Fatalf("%s read as %q, want %q", name, got, want)
			}
		}
		for _, name := range []string{"seq", "payload", "error"} {
			field(t, "message", obj, name)
		}
	})
}

// classifyEvent never passes on an event of a type outside the allow lists,
// read by the test's own means, and sends every request to its check.
func FuzzClassifyEvent(f *testing.F) {
	for _, seed := range seedEvents(f) {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		class, _ := classifyEvent(payload) // must not panic, whatever it is given
		if uniqueKeys(payload) != nil {
			return // the relay classifies only what decodeMessage accepted
		}
		var ev struct {
			Type    string `json:"type"`
			Payload struct {
				Event struct {
					Type    string `json:"type"`
					Payload struct {
						Name string `json:"name"`
					} `json:"payload"`
				} `json:"event"`
			} `json:"payload"`
		}
		json.Unmarshal(payload, &ev) // leniently: what a careless client would see
		switch class {
		case eventForward:
			checkForwardedEvent(t, payload)
			if ev.Type == "client_perform_requested" || ev.Type == "client_call_requested" || ev.Payload.Event.Payload.Name == "connection_requested" {
				t.Fatalf("passed on unchecked: %s", payload)
			}
		case eventOwner:
			se := object(t, "session event", field(t, "session_event", object(t, "session_event", field(t, "event", object(t, "event", payload), "payload")), "event"))
			if text(t, "type", field(t, "session event", se, "type")) != "block_owner_changed" {
				t.Fatalf("taken for an owner change: %s", payload)
			}
		}
	})
}

// Whatever a client.action result holds, what Prexy makes of it for the
// client reads strictly and queues only allowed actions, with the arguments
// the upstream gave for them.
func FuzzFilterActionResult(f *testing.F) {
	for _, seed := range seedActionResults() {
		f.Add([]byte(seed))
	}
	r := testRelay(f)
	f.Fuzz(func(t *testing.T, payload []byte) {
		if uniqueKeys(payload) != nil {
			return // a response's payload is part of a message decodeMessage accepted
		}
		out := r.filterActionResult(context.Background(), payload)
		if out == nil {
			return
		}
		checkActionResult(t, out)
		// Every action kept was in the upstream's list, in this order, with
		// these arguments.
		var in, kept struct {
			ClientActions []json.RawMessage `json:"client_actions"`
		}
		json.Unmarshal(payload, &in)
		json.Unmarshal(out, &kept)
		i := 0
		for _, k := range kept.ClientActions {
			for ; ; i++ {
				if i == len(in.ClientActions) {
					t.Fatalf("queued action %s is not in the upstream's list %s", k, payload)
				}
				var a, b struct {
					Action string          `json:"action"`
					Args   json.RawMessage `json:"args"`
				}
				json.Unmarshal(k, &a)
				if json.Unmarshal(in.ClientActions[i], &b) != nil || b.Action != a.Action {
					continue
				}
				var x, y map[string]any
				if json.Unmarshal(a.Args, &x) == nil && json.Unmarshal(b.Args, &y) == nil && fmt.Sprint(x) == fmt.Sprint(y) {
					i++
					break
				}
			}
		}
	})
}

// Whatever messages an upstream sends, one to a line, everything Prexy makes
// of them for the client reads strictly; events are of allowed types and
// numbered without a gap; requests are for allowed actions with the checked
// arguments; and responses answer requests that wait, once each.
func FuzzFromServer(f *testing.F) {
	msg := func(seq int, payload string) string {
		return fmt.Sprintf(`{"type":"event","seq":%d,"payload":%s}`, seq, payload)
	}
	var all []string
	for i, ev := range seedEvents(f) {
		f.Add([]byte(msg(1, ev)))
		all = append(all, msg(i+1, ev))
	}
	f.Add([]byte(strings.Join(all, "\n")))
	for _, res := range seedActionResults() {
		f.Add([]byte(`{"type":"response","id":"caction","seq":0,"payload":` + res + `}` + "\n" + `{"type":"response","id":"cplain","seq":1,"payload":` + res + `}`))
	}
	f.Add([]byte(testWelcome))
	f.Add([]byte(`{"type":"response","id":"p1","seq":0,"error":{"code":"not_found"}}` + "\n" + `{"type":"response","id":"cagent","seq":0,"payload":{"block_id":"` + blockA + `"}}`))
	f.Add([]byte(msg(1, `{"type":"keymap_changed"}`) + "\n" + msg(1, `{"type":"keymap_changed"}`) + "\n" + msg(5, `{"type":"hosts_changed"}`)))
	f.Add([]byte(`{"type":"event","seq":2,"seq":1,"payload":{"type":"keymap_changed"}}`))

	newRelay := fuzzRelay(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		r := newRelay(t)
		waiting := map[string]requestKind{"plain": requestPlain, "action": requestAction, "agent": requestAgent}
		for id, kind := range waiting {
			r.reqs.add(clientIDPrefix+id, kind)
		}
		events := int64(0)
		for _, line := range bytes.Split(data, []byte("\n")) {
			out, err := r.fromServer(context.Background(), line)
			if err != nil {
				var ce *closeError
				if !errors.As(err, &ce) || out != nil {
					t.Fatalf("fromServer: %v, with %s", err, out)
				}
				return // the connection ends here
			}
			if out == nil {
				continue
			}
			if _, dup, _ := repeatedKey(out); !json.Valid(out) || dup {
				t.Fatalf("made a message that doesn't read strictly: %s", out)
			}
			m := object(t, "message", out)
			onlyKeys(t, "message", m, "type", "id", "seq", "payload", "error")
			var seq int64
			if err := json.Unmarshal(m["seq"], &seq); err != nil {
				t.Fatalf("message without a seq: %s", out)
			}
			switch typ := text(t, "type", m["type"]); typ {
			case "event":
				if events++; seq != events {
					t.Fatalf("event %d is numbered %d", events, seq)
				}
				checkForwardedEvent(t, m["payload"])
			case "response":
				id := text(t, "id", m["id"])
				kind, ok := waiting[id]
				if !ok {
					t.Fatalf("passed on a response to %q, which nothing waits for", id)
				}
				delete(waiting, id)
				if seq < 0 || seq > events {
					t.Fatalf("response seq %d with %d events delivered", seq, events)
				}
				if kind == requestAction && m["payload"] != nil {
					checkActionResult(t, m["payload"])
				}
			default:
				t.Fatalf("made a message of type %q", typ)
			}
		}
	})
}

// A session.select that the Authorizer allows carries exactly the arguments
// the upstream sent, and they name upstream a's own session and window.
func FuzzSessionSelectArgs(f *testing.F) {
	for _, seed := range []string{
		`{"session_id":"` + sessA + `"}`, `{"session_id":"` + sessA + `","window_id":"` + winA + `"}`,
		`{ "window_id" : "` + winA2 + `", "session_id":"` + sessA2 + `" }`,
		`{"session_id":"` + sessB + `","session_id":"` + sessA + `"}`, `{"session_id":"` + sessA + `","session_id":"` + sessB + `"}`,
		`{"Session_ID":"` + sessA + `"}`, `{"session_id":"` + sessA + `"} {}`, `{"session_id":"` + sessA + `","x":1}`,
		`{}`, `null`, `[1]`, `{"session_id":5}`, `{"session_id":"session:a/../b"}`, `{"session_id":"` + sessB + `"}`,
		`{"session_id":"session:0193a1b2-0000-7000-8000-00000000000a"}`,
	} {
		f.Add([]byte(seed), "", "")
	}
	f.Add([]byte(`{"session_id":"`+sessA+`"}`), sessA2, "")
	f.Add([]byte(`{"session_id":"`+sessA+`"}`), sessA, blockA)
	f.Add([]byte(`{"session_id":"`+sessA+`"}`), sessB, blockB)
	auth, up, _ := newTestAuth(f, "session.select")
	f.Fuzz(func(t *testing.T, args []byte, envSession, envBlock string) {
		v := auth.Decide(context.Background(), up, ActionRequest{Action: "session.select", Args: args, SessionID: envSession, BlockID: envBlock})
		if !v.Allowed() {
			if v.Code == "" || v.Args != nil || !strings.HasSuffix(v.Message, "nothing was done.") {
				t.Fatalf("refusal %+v", v)
			}
			return
		}
		if !json.Valid(args) {
			t.Fatalf("allowed arguments that are not JSON: %q", args)
		}
		if key, dup, _ := repeatedKey(args); dup {
			t.Fatalf("allowed arguments that repeat %q: %s", key, args)
		}
		checkSelectArgs(t, v.Args)
		sameArgs(t, v.Args, args)
		if envSession != "" && envSession != sessA && envSession != sessA2 {
			t.Fatalf("allowed from the session %q", envSession)
		}
		if envBlock != "" && (envSession != sessA || envBlock != blockA) {
			t.Fatalf("allowed from the block %q of session %q", envBlock, envSession)
		}
	})
}

// Whatever seqs an upstream sends, the client's numbering of events has no
// gap, and a response's seq is never ahead of the events delivered by its
// upstream seq.
func FuzzSeqMap(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 1, 2, 9, 0}, uint16(3))
	f.Add(bytes.Repeat([]byte{1, 0}, 3*maxDropRuns), uint16(7))
	f.Fuzz(func(t *testing.T, ops []byte, query uint16) {
		var s seqMap
		deliveredUpTo := []int64{0}
		up, delivered := int64(0), int64(0)
		for _, op := range ops {
			// The low bit drops the event; the rest skips numbers before it.
			for range op >> 5 {
				up++
				deliveredUpTo = append(deliveredUpTo, delivered)
			}
			up++
			if !s.advance(up) || s.advance(up) || s.advance(up-int64(op)) {
				t.Fatalf("advance at %d", up)
			}
			if op&1 == 1 {
				s.dropLast()
			} else if delivered++; s.delivered() != delivered {
				t.Fatalf("event %d is the client's %d, want %d", up, s.delivered(), delivered)
			}
			deliveredUpTo = append(deliveredUpTo, delivered)
		}
		if len(s.runs) > maxDropRuns {
			t.Fatalf("%d runs kept", len(s.runs))
		}
		q := int64(query)
		want := delivered
		if q < int64(len(deliveredUpTo)) {
			want = deliveredUpTo[q]
		}
		if got := s.client(q); got < 0 || got > want || (q >= s.exactFrom && got != want) {
			t.Fatalf("client(%d) = %d, want %d (exact from %d)", q, got, want, s.exactFrom)
		}
	})
}
