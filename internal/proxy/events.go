package proxy

import (
	"context"
	"encoding/json"

	"github.com/coder/websocket"
)

// What the relay does with a server-to-client event.
type eventClass int

const (
	eventForward eventClass = iota // pass to the client unchanged
	eventDrop                      // drop and log
	eventPerform                   // client_perform_requested: authorize
	eventCallReq                   // client_call_requested: refuse
	eventTunnel                    // a tunnel's connection_requested: allowed only for agent forwards
	eventOwner                     // block_owner_changed: pass on, and follow agent forwards
)

// Server events of API revision 31 that pass through unchanged. Anything not
// listed here or handled below is unknown and dropped (fail closed).
var forwardServerEvents = map[string]bool{
	"client_changed":               true,
	"client_joined":                true,
	"client_left":                  true,
	"client_performed":             true,
	"client_prompt_ended":          true,
	"client_prompt_requested":      true, // passed through like Rex.app with Remote Control off; see docs/threat-review.md
	"client_script_events_dropped": true,
	"event_dropped":                true,
	"hosts_changed":                true,
	"keymap_changed":               true,
	"session_created":              true,
	"session_destroyed":            true,
	"session_moved":                true,
	"tailscale_status_changed":     true,
}

// Session events (inside session_event) of API revision 31 that pass through.
// block_owner_changed does too, as eventOwner.
var forwardSessionEvents = map[string]bool{
	"active_window_changed":     true,
	"block_closed":              true,
	"block_created":             true,
	"client_connected":          true,
	"client_connection_changed": true,
	"client_disconnected":       true,
	"creator_changed":           true,
	"session_label_changed":     true,
	"session_view_changed":      true,
	"window_closed":             true,
	"window_created":            true,
	"window_label_changed":      true,
}

// Block events (block_event inside session_event) that pass through: those of
// com.superlogical.terminal and com.superlogical.onboarding. The tunnel
// creator's connection_requested, which makes the client dial a local
// connection, is deliberately absent.
var forwardBlockEvents = map[string]bool{
	"bell":                   true,
	"child_exited":           true,
	"clipboard_written":      true,
	"desktop_notification":   true,
	"ports_changed":          true,
	"process_changed":        true,
	"program_resume_changed": true,
	"program_status_changed": true,
	"program_status_removed": true,
	"progress_report":        true,
	"pwd_changed":            true,
	"selection_copied":       true,
	"size_changed":           true,
	"title_changed":          true,
	"url_clicked":            true,
	"step_changed":           true,
}

// classifyEvent decides what to do with an event message's payload. name is
// a readable description for logs. An event whose type, at any level, can't
// be read strictly is dropped.
func classifyEvent(payload json.RawMessage) (class eventClass, name string) {
	var ev struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if decode(payload, &ev) != nil || ev.Type == "" {
		return eventDrop, "malformed event"
	}
	switch ev.Type {
	case "client_perform_requested":
		return eventPerform, ev.Type
	case "client_call_requested":
		return eventCallReq, ev.Type
	case "session_event":
		var se struct {
			Event struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
		}
		if decode(ev.Payload, &se) != nil {
			return eventDrop, "malformed session_event"
		}
		name = "session_event/" + se.Event.Type
		if se.Event.Type == "block_event" {
			var be struct {
				Creator string `json:"creator_name"`
				Name    string `json:"name"`
			}
			if decode(se.Event.Payload, &be) != nil {
				return eventDrop, "malformed block_event"
			}
			name += "/" + be.Creator + "/" + be.Name
			if be.Name == "connection_requested" {
				return eventTunnel, name
			}
			if forwardBlockEvents[be.Name] {
				return eventForward, name
			}
			return eventDrop, name
		}
		if se.Event.Type == "block_owner_changed" {
			return eventOwner, name
		}
		if forwardSessionEvents[se.Event.Type] {
			return eventForward, name
		}
		return eventDrop, name
	}
	if forwardServerEvents[ev.Type] {
		return eventForward, ev.Type
	}
	return eventDrop, ev.Type
}

// event decides whether an event reaches the client, and renumbers it. An
// event whose seq is not higher than the one before ends the connection: the
// upstream numbers events upwards, and prexy's translation of response seqs
// depends on it.
func (r *relay) event(ctx context.Context, m *serverMessage) ([]byte, error) {
	if m.Seq == nil {
		r.warn("dropped event without seq")
		r.refuseUnread(ctx, m.Payload)
		return nil, nil
	}
	if !r.seqs.advance(*m.Seq) {
		r.refuseUnread(ctx, m.Payload)
		r.log.Warn("closed the connection: the upstream's event seq did not go up", "upstream", r.up.cfg.Name, "seq", *m.Seq, "last", r.seqs.last)
		return nil, &closeError{websocket.StatusProtocolError, "the host sent events out of order"}
	}
	var payload json.RawMessage
	class, name := classifyEvent(m.Payload)
	switch class {
	case eventForward:
		payload = m.Payload
	case eventOwner:
		if r.noteOwnerChange(m.Payload) {
			payload = m.Payload
		}
	case eventPerform:
		payload = r.perform(ctx, m.Payload)
	case eventCallReq:
		r.refuseCall(ctx, m.Payload)
	case eventTunnel:
		if r.allowTunnel(m.Payload) {
			payload = m.Payload
		}
	default:
		// If the event is a request that classifyEvent could not read, refuse it.
		r.refuseUnread(ctx, m.Payload)
	}
	if payload == nil {
		if class != eventPerform && class != eventCallReq {
			r.warn("dropped event", "event", truncate(name, 128))
		}
		r.seqs.dropLast()
		return nil, nil
	}
	seq := r.seqs.delivered()
	out := r.encode(serverMessage{Type: "event", Seq: &seq, Payload: payload})
	if out == nil {
		r.seqs.dropLast()
		return nil, nil
	}
	r.lastSeq.Store(seq)
	return out, nil
}
