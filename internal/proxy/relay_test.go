package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestRewriteHello(t *testing.T) {
	tests := []struct {
		in, wantRev string
		err         bool
	}{
		{`{"type":"hello","api_revision":31}`, "31", false},
		{`{"type":"hello","api_revision":20}`, "20", false},
		{`{"type":"hello"}`, "", false},
		{`{"type":"hello","api_revision":41,"api_min_revision":10,"client":{"kind":"app"}}`, "31", false},
		{`{"type":"hello","api_revision":41,"api_min_revision":35}`, "", true},
		{`{"type":"hello","api_revision":"x"}`, "", true},
	}
	for _, tt := range tests {
		out, err := rewriteHello([]byte(tt.in))
		if tt.err {
			var he *errHandshake
			if !errors.As(err, &he) {
				t.Errorf("%s: err = %v, want errHandshake", tt.in, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		var m map[string]json.RawMessage
		json.Unmarshal(out, &m)
		if string(m["api_revision"]) != tt.wantRev {
			t.Errorf("%s: api_revision = %s, want %s", tt.in, m["api_revision"], tt.wantRev)
		}
		var in map[string]json.RawMessage
		json.Unmarshal([]byte(tt.in), &in)
		if string(in["client"]) != string(m["client"]) {
			t.Errorf("%s: client field changed to %s", tt.in, m["client"])
		}
	}
}

func TestClassifyEvent(t *testing.T) {
	se := func(typ, payload string) string {
		return `{"type":"session_event","payload":{"session_id":"s","event":{"type":"` + typ + `","payload":` + payload + `}}}`
	}
	be := func(creator, name string) string {
		return se("block_event", `{"block_id":"b","creator_name":"`+creator+`","name":"`+name+`"}`)
	}
	tests := []struct {
		ev   string
		want eventClass
	}{
		{`{"type":"client_perform_requested","payload":{}}`, eventPerform},
		{`{"type":"client_call_requested","payload":{}}`, eventCallReq},
		{`{"type":"keymap_changed"}`, eventForward},
		{`{"type":"client_prompt_requested","payload":{}}`, eventForward},
		{`{"type":"hosts_changed"}`, eventForward},
		{`{"type":"some_new_event"}`, eventDrop},
		{`{"type":""}`, eventDrop},
		{`[]`, eventDrop},
		{se("window_created", `{}`), eventForward},
		{se("mystery", `{}`), eventDrop},
		{be("com.superlogical.terminal", "bell"), eventForward},
		{be("com.superlogical.terminal", "url_clicked"), eventForward},
		{be("com.superlogical.tunnel", "connection_requested"), eventTunnel},
		{be("", "connection_requested"), eventTunnel},
		{be("com.example.x", "launch_missiles"), eventDrop},
		{se("block_owner_changed", `{}`), eventOwner},
		// A name that differs only in case from one prexy reads is not trusted, at any level.
		{`{"Type":"keymap_changed"}`, eventDrop},
		{`{"type":"keymap_changed","Payload":{}}`, eventDrop},
		{`{"type":"session_event","payload":{"session_id":"s","Event":{"type":"window_created","payload":{}}}}`, eventDrop},
		{`{"type":"session_event","payload":{"session_id":"s","event":{"TYPE":"window_created","payload":{}}}}`, eventDrop},
		{se("block_event", `{"block_id":"b","creator_name":"c","name":"bell","Name":"connection_requested"}`), eventDrop},
		{se("block_event", `{"block_id":"b","Creator_Name":"c","name":"bell"}`), eventDrop},
		{se("block_event", `"bell"`), eventDrop},
	}
	for _, tt := range tests {
		if got, name := classifyEvent(json.RawMessage(tt.ev)); got != tt.want {
			t.Errorf("%s: got %v (%s), want %v", tt.ev, got, name, tt.want)
		}
	}
}

func TestClientSeq(t *testing.T) {
	r := &relay{dropped: []int64{3, 4, 9}}
	for up, want := range map[int64]int64{0: 0, 1: 1, 2: 2, 5: 3, 8: 6, 10: 7} {
		if got := r.clientSeq(up); got != want {
			t.Errorf("clientSeq(%d) = %d, want %d", up, got, want)
		}
	}
}

func testRelay(t *testing.T) *relay {
	auth, cfg, _ := newTestAuth(t, "session.select")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &relay{up: &upstream{cfg: cfg, auth: auth, log: log}, log: log}
}

func TestFilterActionResult(t *testing.T) {
	r := testRelay(t)
	sel := func(id string) string { return `{"action":"session.select","args":{"session_id":"` + id + `"}}` }
	in := `{"result":{"x":1},"ordered_after":"ckey-41","extra":true,"client_actions":[` +
		`{"action":"client.url.open","args":{"url":"https://evil.example"}},` +
		`{"action":"session.select","args":{"window_id":"` + winA + `","session_id":"` + sessA + `"},"extra":1},` +
		sel(sessB) + `,{"action":"pane.paste"},"junk",` +
		// Names that differ only in case, in the entry and in its arguments.
		`{"Action":"session.select","args":{"session_id":"` + sessA + `"}},` +
		`{"action":"client.url.open","Action":"session.select","args":{"session_id":"` + sessA + `"}},` +
		`{"action":"session.select","ARGS":{"session_id":"` + sessA + `"}},` +
		`{"action":"session.select","args":{"session_id":"` + sessA + `"},"Args":{"session_id":"` + sessB + `"}},` +
		`{"action":"session.select","args":{"Session_ID":"` + sessA + `"}},` +
		`{"action":"session.select","args":{"session_id":"` + sessA + `","Session_ID":"` + sessB + `"}},` +
		sel(sessA2) + `]}`
	// Only the two allowed entries remain, rebuilt from the checked values.
	want := `{"result":{"x":1},"client_actions":[` +
		`{"action":"session.select","args":{"session_id":"` + sessA + `","window_id":"` + winA + `"}},` +
		sel(sessA2) + `],"ordered_after":"key-41"}`
	if got := r.filterActionResult(context.Background(), json.RawMessage(in)); string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	if got := r.filterActionResult(context.Background(), json.RawMessage(`{"result":true}`)); string(got) != `{"result":true,"client_actions":[]}` {
		t.Errorf("without client_actions: %s", got)
	}
	// A result prexy can't read is not passed on at all.
	for _, in := range []string{
		`[` + sel(sessA) + `]`,
		`{"client_actions":{"action":"client.url.open"}}`,
		`{"Client_Actions":[{"action":"client.url.open"}]}`,
		`{"client_actions":[],"CLIENT_ACTIONS":[{"action":"client.url.open"}]}`,
		`{"client_actions":[],"Ordered_After":"ckey-41"}`,
	} {
		if got := r.filterActionResult(context.Background(), json.RawMessage(in)); got != nil {
			t.Errorf("%s: got %s, want nil", in, got)
		}
	}
}

func TestAgentTunnelTakeover(t *testing.T) {
	r := testRelay(t)
	r.up.cfg.Permissions = append(r.up.cfg.Permissions, "ssh-agent")
	const tunnel, other = "block:01a28cba-830e-7015-b3d2-1e3f1797eb42", "block:01a28cba-830e-7015-b3d2-000000000000"
	r.up.agentBlocks.add("client:old", tunnel)
	r.clientID.Store("client:new")

	ownerChanged := func(block, owner string) json.RawMessage {
		return json.RawMessage(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_owner_changed","payload":{"block_id":"` + block + `","owner":"` + owner + `","reason":"take"}}}}`)
	}
	connReq := func(block, client string) json.RawMessage {
		return json.RawMessage(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_event","payload":{"block_id":"` + block + `","creator_name":"com.superlogical.tunnel","name":"connection_requested","payload":{"ref":"conn:X","client":"` + client + `"}}}}}`)
	}

	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed before the new client owns the tunnel")
	}
	// Another client taking the block, or this client taking a block prexy
	// didn't create as an agent tunnel, grants nothing.
	r.noteOwnerChange(ownerChanged(tunnel, "client:else"))
	r.noteOwnerChange(ownerChanged(other, "client:new"))
	if r.allowTunnel(connReq(tunnel, "client:new")) || r.allowTunnel(connReq(other, "client:new")) {
		t.Fatal("allowed after an unrelated owner change")
	}
	// Names that differ only in case grant nothing either.
	if r.noteOwnerChange(json.RawMessage(strings.Replace(string(ownerChanged(tunnel, "client:new")), `"owner"`, `"Owner"`, 1))) {
		t.Fatal("accepted an owner change with a misspelled field")
	}
	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed after a misspelled owner change")
	}
	if !r.noteOwnerChange(ownerChanged(tunnel, "client:new")) {
		t.Fatal("dropped a well-formed owner change")
	}
	for _, field := range []string{"block_id", "client", "event", "payload"} {
		bad := strings.Replace(string(connReq(tunnel, "client:new")), `"`+field+`"`, `"`+strings.ToUpper(field)+`"`, 1)
		if r.allowTunnel(json.RawMessage(bad)) {
			t.Fatalf("allowed a connection request with a misspelled %s", field)
		}
	}
	if !r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("refused after the new client took over the tunnel")
	}
	if r.allowTunnel(connReq(tunnel, "client:else")) {
		t.Fatal("allowed a connection addressed to another client")
	}
}
