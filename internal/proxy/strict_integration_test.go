package proxy_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// A real Rex server passes a request's args on byte for byte, so any process
// on it can send the client arguments that name a key twice. prexy refuses
// those, and what it allows reaches the client rebuilt.
func TestIntegrationStrictArgs(t *testing.T) {
	w, sessB, a, _ := setup(t, mode{})
	agentA := agent(t, a)
	appA := w.app["a"].Welcome.Client.ID
	sessA, _, _ := newSession(t, agentA, "a-work")

	for _, args := range []string{
		`{"session_id":"` + sessB + `","session_id":"` + sessA + `"}`,
		`{"session_id":"` + sessA + `","session_id":"` + sessB + `"}`,
		`{"session_id":"` + sessA + `","session_id":"` + sessA + `"}`,
	} {
		err := perform(t, agentA, appA, "session.select", json.RawMessage(args), nil)
		if code(err) != "bad_request" || !strings.Contains(err.Error(), "nothing was done") {
			t.Errorf("%s: %v, want bad_request from prexy", args, err)
		}
	}
	if n := len(w.rec["a"].ofType("client_perform_requested")); n != 0 {
		t.Fatalf("the client received %d refused requests", n)
	}

	if err := perform(t, agentA, appA, "session.select", json.RawMessage(`{ "session_id" : "`+sessA+`" }`), nil); err != nil {
		t.Fatalf("perform: %v", err)
	}
	var got struct {
		Action string          `json:"action"`
		Args   json.RawMessage `json:"args"`
	}
	json.Unmarshal(w.rec["a"].waitFor(t, "client_perform_requested", 1)[0], &got)
	if want := `{"session_id":"` + sessA + `"}`; got.Action != "session.select" || string(got.Args) != want {
		t.Fatalf("client got %s %s, want session.select %s", got.Action, got.Args, want)
	}
	// The refused events left no gap in the client's numbering.
	for i, s := range w.rec["a"].seqs() {
		if s != int64(i+1) {
			t.Fatalf("seqs %v have a gap at %d", w.rec["a"].seqs(), i)
		}
	}
}
