package proxy

import (
	"context"
	"encoding/json"
	"strings"
)

// Response filtering: a response reaches the client only if a request waits
// for it, with its seq translated, and with the client actions queued in a
// client.action result reduced to the ones the upstream is permitted.

// response passes on the response to a request the client is waiting on,
// after the checks that request calls for. A response to anything else is
// dropped: one that nothing asked for, or a second one to a request already
// answered, by the upstream or by prexy.
func (r *relay) response(ctx context.Context, m *serverMessage) []byte {
	upID := m.ID
	if r.replies.take(upID) {
		if m.failed() {
			r.warn("upstream rejected prexy's reply", "error", truncate(string(m.Error), 256))
		}
		return nil
	}
	kind, ok := r.reqs.take(upID)
	if !ok {
		r.warn("dropped response that answers no waiting request")
		return nil
	}
	if m.Seq == nil || *m.Seq < 0 {
		r.warn("dropped response without a valid seq")
		return r.failResponse(upID)
	}
	seq := r.seqs.client(*m.Seq)
	m.ID, m.Seq = strings.TrimPrefix(upID, clientIDPrefix), &seq
	if kind == requestAgent && !m.failed() {
		var p struct {
			BlockID string `json:"block_id"`
		}
		if err := decode(m.Payload, &p); err != nil || checkID(p.BlockID, "block") != nil {
			// The client must not take a tunnel for created that prexy will not serve.
			r.warn("dropped malformed answer to an SSH agent forward")
			return r.failResponse(upID)
		}
		if !r.up.agentBlocks.add(r.me(), p.BlockID) {
			// Without a client ID from the welcome there is no one to serve
			// it for, and a block the upstream gave out before, for a
			// request that created something else, is not an agent tunnel.
			r.warn("dropped answer to an SSH agent forward: prexy could not record the tunnel", "block", p.BlockID, "client", truncate(r.me(), 64))
			return r.failResponse(upID)
		}
		r.note("SSH agent forward created", "block", p.BlockID, "client", r.me())
	}
	if kind == requestBlock && !m.failed() && m.Payload != nil {
		// Remember the block as not an agent tunnel. One that is known as
		// an agent tunnel can't also be what this request created.
		var p struct {
			BlockID string `json:"block_id"`
		}
		if err := decode(m.Payload, &p); err != nil || !r.up.agentBlocks.addOther(p.BlockID) {
			r.warn("dropped answer to a new block: it is malformed or names an SSH agent forward", "block", truncate(p.BlockID, maxTunnelIDLen))
			return r.failResponse(upID)
		}
	}
	if kind == requestAction && m.Payload != nil {
		if m.Payload = r.filterActionResult(ctx, m.Payload); m.Payload == nil {
			return r.failResponse(upID)
		}
	}
	return r.encode(m)
}

// actionResult is the result of client.action.
type actionResult struct {
	Result        json.RawMessage   `json:"result,omitempty"`
	ClientActions []json.RawMessage `json:"client_actions"`
	OrderedAfter  string            `json:"ordered_after,omitempty"`
}

// maxQueuedActions bounds the client actions prexy checks in one
// client.action result. Each check of a permitted action asks every
// upstream, and one result can hold tens of thousands of entries. Rex.app
// queues one or two. Entries past the limit are removed, never allowed.
const maxQueuedActions = 16

// queuedAction is one entry of client_actions.
type queuedAction struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// filterActionResult checks every client action queued in a client.action
// result against the upstream's permissions, and maps ordered_after back to
// the client's request id. The result is rebuilt: an allowed action carries
// the name and arguments prexy checked, and the others are left out, as are
// all past the first maxQueuedActions. It returns nil for a result it can't
// read.
func (r *relay) filterActionResult(ctx context.Context, payload json.RawMessage) json.RawMessage {
	var p actionResult
	if err := decode(payload, &p); err != nil {
		r.warn("dropped malformed client.action result", "err", err)
		return nil
	}
	p.OrderedAfter, _ = strings.CutPrefix(p.OrderedAfter, clientIDPrefix)
	kept := []json.RawMessage{}
	if n := len(p.ClientActions); n > maxQueuedActions {
		r.warn("removed queued client actions past the limit", "queued", n, "limit", maxQueuedActions)
		p.ClientActions = p.ClientActions[:maxQueuedActions]
	}
	for _, q := range p.ClientActions {
		var a queuedAction
		if err := decode(q, &a); err != nil {
			r.warn("removed malformed queued client action", "err", err)
			continue
		}
		v := r.up.auth.Decide(ctx, r.up.cfg, ActionRequest{Action: a.Action, Args: a.Args})
		if !v.Allowed() {
			r.warn("removed queued client action", v.logged("action", truncate(a.Action, 64), "code", v.Code, "reason", v.Message)...)
			continue
		}
		if b := r.encode(queuedAction{Action: a.Action, Args: v.Args}); b != nil {
			r.note("allowed queued client action", v.logged("action", truncate(a.Action, 64))...)
			kept = append(kept, b)
		}
	}
	p.ClientActions = kept
	return r.encode(p)
}
