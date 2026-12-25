package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/rex"
)

// Request IDs on the upstream connection carry a prefix, so prexy's own
// requests (client.reply refusals) can never collide with the client's.
const (
	clientIDPrefix = "c"
	proxyIDPrefix  = "p"
)

// decideTimeout bounds one authorization, including the queries it makes.
const decideTimeout = 5 * time.Second

// relay joins one native-client control connection to one upstream control connection.
type relay struct {
	up     *upstream
	client *websocket.Conn
	server *websocket.Conn
	log    *slog.Logger

	nextProxyID atomic.Int64
	// actionReqs holds upstream ids of in-flight client.action requests, whose
	// responses carry client_actions to filter.
	actionReqs sync.Map

	// agentReqs holds upstream ids of in-flight requests creating an SSH agent tunnel.
	agentReqs sync.Map
	// clientID is the client this connection serves, from the welcome.
	clientID atomic.Value
	// lastSeq is the seq of the last event sent to the client, for responses prexy makes itself.
	lastSeq atomic.Int64

	// Server-to-client state, touched only by serverToClient.
	dropped []int64 // upstream seqs of events not delivered, ascending
}

// errHello is a malformed or unusable hello from the client.
type errHello struct {
	status websocket.StatusCode
	reason string
}

func (e *errHello) Error() string { return e.reason }

// run relays until either side ends, then ends the other side the same way:
// a close frame is passed on, and a dropped connection is dropped, so that the
// server keeps the client for a reconnect.
func (r *relay) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var once sync.Once
	finish := func(from string, err error, to *websocket.Conn, other *websocket.Conn) {
		once.Do(func() {
			r.log.Debug("control connection ended", "side", from, "err", err)
			endLike(err, to)
			other.CloseNow()
			cancel()
		})
	}
	go func() {
		err := r.clientToServer(ctx)
		var he *errHello
		if errors.As(err, &he) {
			r.log.Warn("refused client hello", "upstream", r.up.cfg.Name, "reason", he.reason)
			finish("client", err, r.client, r.server)
			return
		}
		finish("client", err, r.server, r.client)
	}()
	err := r.serverToClient(ctx)
	finish("server", err, r.client, r.server)
}

// endLike ends conn the way the other side ended: with the same close status,
// or abruptly if there was no close frame.
func endLike(err error, conn *websocket.Conn) {
	var he *errHello
	if errors.As(err, &he) {
		conn.Close(he.status, he.reason)
		return
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		switch ce.Code {
		case websocket.StatusNoStatusRcvd:
			conn.Close(websocket.StatusNormalClosure, "")
			return
		case websocket.StatusAbnormalClosure, websocket.StatusTLSHandshake:
		default:
			reason := ce.Reason
			if len(reason) > 120 {
				reason = reason[:120]
			}
			if conn.Close(ce.Code, reason) == nil {
				return
			}
		}
	}
	conn.CloseNow()
}

func (r *relay) clientToServer(ctx context.Context) error {
	first := true
	for {
		typ, data, err := r.client.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			// Rex closes on binary control messages; let the server do it.
			if err := r.server.Write(ctx, typ, data); err != nil {
				return err
			}
			continue
		}
		if first {
			first = false
			if data, err = rewriteHello(data); err != nil {
				return err
			}
		} else {
			var reply []byte
			if data, reply = r.rewriteRequest(data); reply != nil {
				if err := r.client.Write(ctx, websocket.MessageText, reply); err != nil {
					return err
				}
				continue
			}
		}
		if err := r.server.Write(ctx, websocket.MessageText, data); err != nil {
			return err
		}
	}
}

// rewriteHello pins the connection to the API revision prexy understands. The
// server then translates every message to that revision's shapes.
func rewriteHello(data []byte) ([]byte, error) {
	var h map[string]json.RawMessage
	if json.Unmarshal(data, &h) != nil || string(h["type"]) != `"hello"` {
		// Not a hello: pass it on and let the server close the connection.
		return data, nil
	}
	rev, err := intField(h, "api_revision")
	if err != nil {
		return nil, &errHello{websocket.StatusProtocolError, "protocol error"}
	}
	minRev, err := intField(h, "api_min_revision")
	if err != nil {
		return nil, &errHello{websocket.StatusProtocolError, "protocol error"}
	}
	if minRev > rex.APIRevision {
		return nil, &errHello{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: prexy supports up to %d, update prexy", rex.APIRevision)}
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

// rewriteRequest prefixes the request id, strips the cross-server fields of
// client.action, and checks requests that create an SSH agent tunnel. If it
// answers a request itself, it returns that response as reply. Messages it
// can't parse go through unchanged, so the server reports the protocol error
// as it would without prexy.
func (r *relay) rewriteRequest(data []byte) (out, reply []byte) {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil {
		return data, nil
	}
	var id, method string
	if json.Unmarshal(m["id"], &id) != nil || id == "" {
		return data, nil
	}
	json.Unmarshal(m["method"], &method)
	upID := clientIDPrefix + id
	m["id"], _ = json.Marshal(upID)
	if method == "session.new_block" {
		if p, ok := agentTunnelRequest(m["payload"]); ok {
			if !r.up.cfg.Allows("ssh-agent") {
				r.log.Warn("refused SSH agent forward", "upstream", r.up.cfg.Name)
				return nil, r.localError(id, codeRefused, 403, fmt.Sprintf("prexy does not permit host %q to use your SSH agent; nothing was done.", r.up.cfg.Name))
			}
			// The owner's local agent path is for display only; keep it private.
			m["payload"] = p
			r.agentReqs.Store(upID, true)
		}
	}
	if method == "client.action" {
		r.actionReqs.Store(upID, true)
		var p map[string]json.RawMessage
		if json.Unmarshal(m["payload"], &p) == nil && (p["servers"] != nil || p["server"] != nil) {
			delete(p, "servers")
			delete(p, "server")
			m["payload"], _ = json.Marshal(p)
			r.log.Info("stripped cross-server fields from client.action", "upstream", r.up.cfg.Name)
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return data, nil
	}
	return out, nil
}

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

// localError builds an error response to a client request prexy answers itself.
func (r *relay) localError(id, code string, status int, message string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": "response", "id": id, "seq": r.lastSeq.Load(),
		"error": map[string]any{"code": code, "message": message, "status": status},
	})
	return b
}

func (r *relay) serverToClient(ctx context.Context) error {
	first := true
	for {
		typ, data, err := r.server.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(data, &m) != nil {
			r.log.Warn("dropped malformed message from upstream", "upstream", r.up.cfg.Name)
			continue
		}
		var mtype string
		json.Unmarshal(m["type"], &mtype)

		var out []byte
		switch {
		case first && mtype == "welcome":
			out = r.welcome(m)
		case mtype == "response":
			out = r.response(ctx, m)
		case mtype == "event":
			out = r.event(ctx, m)
		default:
			r.log.Warn("dropped unknown message from upstream", "upstream", r.up.cfg.Name, "type", mtype)
		}
		first = false
		if out != nil {
			if err := r.client.Write(ctx, websocket.MessageText, out); err != nil {
				return err
			}
		}
	}
}

// welcome removes ways around prexy: carriers (such as QUIC on another port)
// and optional features prexy doesn't know.
func (r *relay) welcome(m map[string]json.RawMessage) []byte {
	var c struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(m["client"], &c) == nil {
		r.clientID.Store(c.ID)
	}
	if m["carriers"] != nil || m["features"] != nil {
		delete(m, "carriers")
		delete(m, "features")
		r.log.Debug("removed carriers and features from welcome", "upstream", r.up.cfg.Name)
	}
	out, _ := json.Marshal(m)
	return out
}

// clientSeq maps an upstream seq to the client's numbering, which leaves out
// the events prexy dropped so the client still sees no gaps.
func (r *relay) clientSeq(up int64) int64 {
	n := sort.Search(len(r.dropped), func(i int) bool { return r.dropped[i] > up })
	return up - int64(n)
}

func (r *relay) setSeq(m map[string]json.RawMessage) {
	var seq int64
	if json.Unmarshal(m["seq"], &seq) == nil {
		cs := r.clientSeq(seq)
		m["seq"] = json.RawMessage(strconv.FormatInt(cs, 10))
		if string(m["type"]) == `"event"` {
			r.lastSeq.Store(cs)
		}
	}
}

func (r *relay) drop(m map[string]json.RawMessage) {
	var seq int64
	if json.Unmarshal(m["seq"], &seq) == nil {
		r.dropped = append(r.dropped, seq)
	}
}

func (r *relay) response(ctx context.Context, m map[string]json.RawMessage) []byte {
	var id string
	json.Unmarshal(m["id"], &id)
	if strings.HasPrefix(id, proxyIDPrefix) {
		if m["error"] != nil {
			r.log.Warn("upstream rejected prexy's reply", "upstream", r.up.cfg.Name, "error", string(m["error"]))
		}
		return nil
	}
	orig, ok := strings.CutPrefix(id, clientIDPrefix)
	if !ok {
		r.log.Warn("dropped response with unknown id", "upstream", r.up.cfg.Name)
		return nil
	}
	m["id"], _ = json.Marshal(orig)
	r.setSeq(m)
	if _, isAgent := r.agentReqs.LoadAndDelete(id); isAgent && m["error"] == nil {
		var p struct {
			BlockID string `json:"block_id"`
		}
		if json.Unmarshal(m["payload"], &p) == nil && p.BlockID != "" {
			r.up.agentBlocks.add(r.me(), p.BlockID)
			r.log.Info("SSH agent forward created", "upstream", r.up.cfg.Name, "block", p.BlockID, "client", r.me())
		}
	}
	if _, isAction := r.actionReqs.LoadAndDelete(id); isAction && m["payload"] != nil {
		m["payload"] = r.filterActionResult(ctx, m["payload"])
	}
	out, _ := json.Marshal(m)
	return out
}

// filterActionResult checks every client action queued in a client.action
// result against the upstream's permissions, removing those not allowed, and
// maps ordered_after back to the client's request id.
func (r *relay) filterActionResult(ctx context.Context, payload json.RawMessage) json.RawMessage {
	var p map[string]json.RawMessage
	if json.Unmarshal(payload, &p) != nil {
		return payload
	}
	var after string
	if json.Unmarshal(p["ordered_after"], &after) == nil && after != "" {
		after, _ = strings.CutPrefix(after, clientIDPrefix)
		p["ordered_after"], _ = json.Marshal(after)
	}
	var queued []json.RawMessage
	if raw := p["client_actions"]; raw != nil && string(raw) != "null" {
		if json.Unmarshal(raw, &queued) != nil {
			r.log.Warn("removed malformed client_actions", "upstream", r.up.cfg.Name)
			p["client_actions"] = json.RawMessage("[]")
		}
	}
	kept := []json.RawMessage{}
	for _, q := range queued {
		var a struct {
			Action string          `json:"action"`
			Args   json.RawMessage `json:"args"`
		}
		if json.Unmarshal(q, &a) != nil {
			r.log.Warn("removed malformed queued client action", "upstream", r.up.cfg.Name)
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, decideTimeout)
		v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: a.Action, Args: a.Args})
		cancel()
		if v.Allowed() {
			r.log.Info("allowed queued client action", "upstream", r.up.cfg.Name, "action", a.Action)
			kept = append(kept, q)
			continue
		}
		r.log.Warn("removed queued client action", "upstream", r.up.cfg.Name, "action", a.Action, "code", v.Code, "reason", v.Message)
	}
	if queued != nil {
		p["client_actions"], _ = json.Marshal(kept)
	}
	out, _ := json.Marshal(p)
	return out
}

func (r *relay) event(ctx context.Context, m map[string]json.RawMessage) []byte {
	class, name := classifyEvent(m["payload"])
	switch class {
	case eventForward:
		r.noteOwnerChange(m["payload"])
		r.setSeq(m)
		out, _ := json.Marshal(m)
		return out
	case eventPerform:
		if r.perform(ctx, m["payload"]) {
			r.setSeq(m)
			out, _ := json.Marshal(m)
			return out
		}
	case eventCallReq:
		r.refuseCall(ctx, m["payload"])
	case eventTunnel:
		if r.allowTunnel(m["payload"]) {
			r.setSeq(m)
			out, _ := json.Marshal(m)
			return out
		}
		r.log.Warn("dropped event", "upstream", r.up.cfg.Name, "event", name)
	default:
		r.log.Warn("dropped event", "upstream", r.up.cfg.Name, "event", name)
	}
	r.drop(m)
	return nil
}

type performEvent struct {
	CallID    string          `json:"call_id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args"`
	Origin    string          `json:"origin"`
	SessionID string          `json:"session_id"`
	BlockID   string          `json:"block_id"`
	Requester struct {
		ClientID string `json:"client_id"`
		Info     struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"info"`
		Principal struct {
			Kind    string `json:"kind"`
			Display string `json:"display"`
		} `json:"principal"`
	} `json:"requester"`
}

// perform authorizes a client_perform_requested event. It returns true to
// deliver the event; otherwise it has already answered the server.
func (r *relay) perform(ctx context.Context, payload json.RawMessage) bool {
	var ev struct {
		Payload performEvent `json:"payload"`
	}
	if json.Unmarshal(payload, &ev) != nil || ev.Payload.CallID == "" {
		r.log.Warn("dropped malformed client_perform_requested", "upstream", r.up.cfg.Name)
		return false
	}
	p := ev.Payload
	dctx, cancel := context.WithTimeout(ctx, decideTimeout)
	v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: p.Action, Args: p.Args, SessionID: p.SessionID, BlockID: p.BlockID})
	cancel()
	attrs := []any{
		"upstream", r.up.cfg.Name, "action", p.Action, "origin", p.Origin,
		"requester", p.Requester.ClientID, "requester_name", p.Requester.Info.Name,
		"principal", p.Requester.Principal.Kind + ":" + p.Requester.Principal.Display,
	}
	if v.Allowed() {
		r.log.Info("allowed client action", attrs...)
		return true
	}
	r.log.Warn("refused client action", append(attrs, "code", v.Code, "reason", v.Message)...)
	r.reply(ctx, p.CallID, v)
	return false
}

func (r *relay) refuseCall(ctx context.Context, payload json.RawMessage) {
	var ev struct {
		Payload struct {
			CallID string `json:"call_id"`
			Server string `json:"server"`
			Method string `json:"method"`
		} `json:"payload"`
	}
	if json.Unmarshal(payload, &ev) != nil || ev.Payload.CallID == "" {
		r.log.Warn("dropped malformed client_call_requested", "upstream", r.up.cfg.Name)
		return
	}
	v := Verdict{codeRefused, "prexy does not make calls on other servers for a remote host; nothing was done."}
	r.log.Warn("refused cross-server call", "upstream", r.up.cfg.Name, "server", ev.Payload.Server, "method", ev.Payload.Method)
	r.reply(ctx, ev.Payload.CallID, v)
}

// reply answers a call with client.reply as a request of prexy's own.
func (r *relay) reply(ctx context.Context, callID string, v Verdict) {
	id := proxyIDPrefix + strconv.FormatInt(r.nextProxyID.Add(1), 10)
	b, _ := json.Marshal(map[string]any{
		"type": "request", "id": id, "method": "client.reply",
		"payload": map[string]any{"call_id": callID, "error": map[string]string{"code": v.Code, "message": v.Message}},
	})
	if err := r.server.Write(ctx, websocket.MessageText, b); err != nil {
		r.log.Warn("could not send refusal", "upstream", r.up.cfg.Name, "err", err)
	}
}

func (r *relay) me() string {
	id, _ := r.clientID.Load().(string)
	return id
}

// noteOwnerChange follows block_owner_changed events. When this client
// becomes the owner of an SSH agent tunnel created through prexy, such as a
// forwarder that reconnected as a new client and claimed its tunnel again with
// session.own_block, the tunnel's connection requests are allowed for it too.
func (r *relay) noteOwnerChange(payload json.RawMessage) {
	var ev struct {
		Type    string `json:"type"`
		Payload struct {
			Event struct {
				Type    string `json:"type"`
				Payload struct {
					BlockID string `json:"block_id"`
					Owner   string `json:"owner"`
				} `json:"payload"`
			} `json:"event"`
		} `json:"payload"`
	}
	if json.Unmarshal(payload, &ev) != nil || ev.Type != "session_event" || ev.Payload.Event.Type != "block_owner_changed" {
		return
	}
	p := ev.Payload.Event.Payload
	me := r.me()
	if me == "" || p.Owner != me || !r.up.cfg.Allows("ssh-agent") {
		return
	}
	if !r.up.agentBlocks.has(me, p.BlockID) && r.up.agentBlocks.adopt(me, p.BlockID) {
		r.log.Info("SSH agent forward taken over", "upstream", r.up.cfg.Name, "block", p.BlockID, "client", me)
	}
}

// allowTunnel passes a tunnel's connection_requested only when it is for an
// SSH agent tunnel this client created through prexy, addressed to this
// client, on a host with the ssh-agent permission.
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
	if json.Unmarshal(payload, &ev) != nil {
		return false
	}
	be := ev.Payload.Event.Payload
	me := r.me()
	return r.up.cfg.Allows("ssh-agent") && me != "" && be.Payload.Client == me && r.up.agentBlocks.has(me, be.BlockID)
}
