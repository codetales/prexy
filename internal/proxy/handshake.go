package proxy

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/rex"
)

// Handshake validation: the client's hello is pinned to the API revision
// Prexy understands, and the upstream's welcome is checked and rebuilt
// before anything else passes.

// rewriteHello pins the connection to the API revision Prexy understands. The
// server then translates every message to that revision's shapes.
func rewriteHello(data []byte) ([]byte, error) {
	var h map[string]json.RawMessage
	if json.Unmarshal(data, &h) != nil || string(h["type"]) != `"hello"` {
		// Not a hello: pass it on and let the server close the connection.
		return data, nil
	}
	rev, err := intField(h, "api_revision")
	if err != nil {
		return nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
	minRev, err := intField(h, "api_min_revision")
	if err != nil {
		return nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
	if minRev > rex.APIRevision {
		return nil, &closeError{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: Prexy supports up to %d, update Prexy", rex.APIRevision)}
	}
	if rev <= rex.APIRevision {
		return data, nil
	}
	h["api_revision"] = json.RawMessage(strconv.Itoa(rex.APIRevision))
	return json.Marshal(h)
}

func intField(m map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := m[key]
	if !ok || string(raw) == "null" {
		return 0, nil
	}
	var n int64
	err := json.Unmarshal(raw, &n)
	return n, err
}

// welcomeMessage holds every welcome field of API revision 31. The client's
// welcome is rebuilt from it without the ways around Prexy: carriers (such as
// QUIC on another port), optional features, and fields Prexy doesn't know.
type welcomeMessage struct {
	Type     string          `json:"type"`
	Protocol string          `json:"protocol"`
	Limits   json.RawMessage `json:"limits,omitempty"`
	Carriers json.RawMessage `json:"carriers,omitempty"`
	Client   *struct {
		ID             string `json:"id"`
		ReconnectToken string `json:"reconnect_token"`
		Resumed        bool   `json:"resumed,omitempty"`
	} `json:"client,omitempty"`
	Features          json.RawMessage `json:"features,omitempty"`
	APIRevision       int64           `json:"api_revision"`
	APIServerRevision int64           `json:"api_server_revision,omitempty"`
	APIMinRevision    int64           `json:"api_min_revision,omitempty"`
}

// welcome checks the upstream's first message, which must be a welcome that
// settles on the API revision Prexy understands. Any other revision has
// shapes Prexy's checks were not written for.
func (r *relay) welcome(data []byte) ([]byte, error) {
	var w welcomeMessage
	if err := decodeMessage(data, &w); err != nil || w.Type != "welcome" || w.Protocol != rex.ControlSubprotocol {
		return nil, &closeError{websocket.StatusProtocolError, "the upstream did not start with a valid welcome"}
	}
	if w.APIRevision != rex.APIRevision {
		return nil, &closeError{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: Prexy needs %d, the connection uses %d", rex.APIRevision, w.APIRevision)}
	}
	if w.Client != nil {
		r.clientID.Store(w.Client.ID)
	}
	if w.Carriers != nil || w.Features != nil {
		w.Carriers, w.Features = nil, nil
		r.log.Debug("removed carriers and features from welcome", "upstream", r.up.cfg.Name)
	}
	return r.encode(w), nil
}
