package proxy

import (
	"encoding/json"
)

// Tunnel checks: a tunnel makes the client open local connections, so its
// connection requests pass only for the SSH agent tunnels that agentBlocks
// remembers. The request that creates one is recognized here, and changes of
// a tunnel's owner are followed.

// agentTunnelRequest reports whether a session.new_block payload creates an
// SSH agent tunnel, and returns the payload without options.client_target.
func agentTunnelRequest(payload json.RawMessage) (json.RawMessage, bool) {
	var p map[string]json.RawMessage
	if json.Unmarshal(payload, &p) != nil {
		return payload, false
	}
	var flavor string
	json.Unmarshal(p["flavor"], &flavor)
	var opts map[string]json.RawMessage
	json.Unmarshal(p["options"], &opts)
	if flavor != "com.superlogical.tunnel.listen" || string(opts["ssh_agent"]) != "true" {
		return payload, false
	}
	delete(opts, "client_target")
	p["options"], _ = json.Marshal(opts)
	out, _ := json.Marshal(p)
	return out, true
}

// noteOwnerChange follows a block_owner_changed event. When this client
// becomes the owner of an SSH agent tunnel created through Prexy that it
// claimed on this connection with session.own_block, as a forwarder does
// that reconnected as a new client, the tunnel's connection requests are
// allowed for it too. The event alone is not enough: the upstream sends it,
// and could name a client that never asked for the tunnel. It returns false
// for an event it can't read, which is then dropped.
func (r *relay) noteOwnerChange(payload json.RawMessage) bool {
	var ev struct {
		Payload struct {
			Event struct {
				Payload struct {
					BlockID string `json:"block_id"`
					Owner   string `json:"owner"`
				} `json:"payload"`
			} `json:"event"`
		} `json:"payload"`
	}
	if decode(payload, &ev) != nil {
		return false
	}
	p := ev.Payload.Event.Payload
	me := r.me()
	if me == "" || p.Owner != me || !r.up.cfg.Allows("ssh-agent") {
		return true
	}
	if r.claims.has(p.BlockID) && !r.up.agentBlocks.has(me, p.BlockID) && r.up.agentBlocks.adopt(me, p.BlockID) {
		// The upstream decides how often a tunnel changes hands.
		r.note("SSH agent forward taken over", "block", truncate(p.BlockID, maxTunnelIDLen), "client", me)
	}
	return true
}

// allowTunnel passes a tunnel's connection_requested only when it is for an
// SSH agent tunnel this client created through Prexy, addressed to this
// client, on an upstream with the ssh-agent permission.
func (r *relay) allowTunnel(payload json.RawMessage) bool {
	var ev struct {
		Payload struct {
			Event struct {
				Payload struct {
					BlockID string `json:"block_id"`
					Payload struct {
						Client string `json:"client"`
					} `json:"payload"`
				} `json:"payload"`
			} `json:"event"`
		} `json:"payload"`
	}
	if decode(payload, &ev) != nil {
		return false
	}
	be := ev.Payload.Event.Payload
	me := r.me()
	return r.up.cfg.Allows("ssh-agent") && me != "" && be.Payload.Client == me && r.up.agentBlocks.has(me, be.BlockID)
}
