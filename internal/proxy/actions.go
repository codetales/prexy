package proxy

import (
	"context"
	"encoding/json"
	"time"

	"github.com/coder/websocket"
)

// Client action requests: the events with which an upstream asks the native
// client to act. client_perform_requested is authorized and rebuilt, and
// client_call_requested is refused. Whatever prexy does not deliver it
// answers itself with client.reply, so the requester doesn't wait.

// decideTimeout bounds one authorization, including the queries it makes.
const decideTimeout = 5 * time.Second

// performEvent is the payload of client_perform_requested. An allowed
// request is rebuilt from it for the client, with the arguments prexy checked.
type performEvent struct {
	CallID    string          `json:"call_id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args,omitempty"`
	Origin    string          `json:"origin,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	BlockID   string          `json:"block_id,omitempty"`
	Requester json.RawMessage `json:"requester,omitempty"`
}

// requester is what prexy logs of a request's requester.
type requester struct {
	ClientID string `json:"client_id"`
	Info     struct {
		Name string `json:"name"`
	} `json:"info"`
	Principal struct {
		Kind    string `json:"kind"`
		Display string `json:"display"`
	} `json:"principal"`
}

// perform authorizes a client_perform_requested event. It returns the event
// to deliver, rebuilt from the values it checked; otherwise it returns nil
// and has already answered the server.
func (r *relay) perform(ctx context.Context, payload json.RawMessage) json.RawMessage {
	var ev struct {
		Payload performEvent `json:"payload"`
	}
	var who requester
	err := decode(payload, &ev)
	if err == nil {
		err = decode(ev.Payload.Requester, &who)
	}
	if err != nil || ev.Payload.CallID == "" {
		r.warn("dropped malformed client_perform_requested", "err", err)
		r.refuseUnread(ctx, payload)
		return nil
	}
	p := ev.Payload
	dctx, cancel := context.WithTimeout(ctx, decideTimeout)
	v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: p.Action, Args: p.Args, SessionID: p.SessionID, BlockID: p.BlockID})
	cancel()
	attrs := []any{
		"action", truncate(p.Action, 64), "origin", truncate(p.Origin, 64),
		"requester", truncate(who.ClientID, 128), "requester_name", truncate(who.Info.Name, 128),
		"principal", truncate(who.Principal.Kind+":"+who.Principal.Display, 128),
	}
	if !v.Allowed() {
		r.warn("refused client action", v.logged(append(attrs, "code", v.Code, "reason", v.Message)...)...)
		r.reply(ctx, p.CallID, v)
		return nil
	}
	p.Args = v.Args
	out := r.encode(struct {
		Type    string       `json:"type"`
		Payload performEvent `json:"payload"`
	}{"client_perform_requested", p})
	if out == nil {
		r.reply(ctx, p.CallID, deny(codeInternal, "prexy could not pass the request on; nothing was done."))
		return nil
	}
	r.note("allowed client action", v.logged(attrs...)...)
	return out
}

func (r *relay) refuseCall(ctx context.Context, payload json.RawMessage) {
	var ev struct {
		Payload struct {
			CallID string `json:"call_id"`
			Server string `json:"server"`
			Method string `json:"method"`
		} `json:"payload"`
	}
	if err := decode(payload, &ev); err != nil || ev.Payload.CallID == "" {
		r.warn("dropped malformed client_call_requested", "err", err)
		r.refuseUnread(ctx, payload)
		return
	}
	r.warn("refused cross-server call", "server", truncate(ev.Payload.Server, 128), "method", truncate(ev.Payload.Method, 64))
	r.reply(ctx, ev.Payload.CallID, deny(codeRefused, "prexy does not make calls on other servers for a remote host; nothing was done."))
}

// refuseUnread refuses the request in an event that prexy dropped because it
// could not read it strictly, so that the requester doesn't wait for an
// answer. The call_id is read leniently here: a wrong one only makes the
// server reject the refusal.
func (r *relay) refuseUnread(ctx context.Context, event json.RawMessage) {
	var ev struct {
		Type    string `json:"type"`
		Payload struct {
			CallID string `json:"call_id"`
		} `json:"payload"`
	}
	if json.Unmarshal(event, &ev) != nil || ev.Payload.CallID == "" {
		return
	}
	if ev.Type == "client_perform_requested" || ev.Type == "client_call_requested" {
		r.reply(ctx, ev.Payload.CallID, deny(codeBadRequest, "prexy could not read the request unambiguously; nothing was done."))
	}
}

// reply answers a call with client.reply as a request of prexy's own. Only
// serverToClient calls it.
func (r *relay) reply(ctx context.Context, callID string, v Verdict) {
	id := r.replies.add()
	b, _ := json.Marshal(map[string]any{
		"type": "request", "id": id, "method": "client.reply",
		"payload": map[string]any{"call_id": callID, "error": map[string]string{"code": v.Code, "message": v.Message}},
	})
	if err := r.server.Write(ctx, websocket.MessageText, b); err != nil {
		r.warn("could not send refusal", "err", err)
	}
}
