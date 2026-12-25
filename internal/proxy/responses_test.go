package proxy

import (
	"context"
	"encoding/json"
	"testing"
)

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
