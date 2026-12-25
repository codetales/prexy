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

// errHandshake is a hello from the client or a welcome from the upstream that
// prexy can't accept. It ends the connection with a close status.
type errHandshake struct {
	status websocket.StatusCode
	reason string
}

func (e *errHandshake) Error() string { return e.reason }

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
		var he *errHandshake
		if errors.As(err, &he) {
			r.log.Warn("refused client hello", "upstream", r.up.cfg.Name, "reason", he.reason)
			finish("client", err, r.client, r.server)
			return
		}
		finish("client", err, r.server, r.client)
	}()
	err := r.serverToClient(ctx)
	var he *errHandshake
	if errors.As(err, &he) {
		r.log.Warn("refused upstream welcome", "upstream", r.up.cfg.Name, "reason", he.reason)
	}
	finish("server", err, r.client, r.server)
}

// endLike ends conn the way the other side ended: with the same close status,
// or abruptly if there was no close frame.
func endLike(err error, conn *websocket.Conn) {
	var he *errHandshake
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
		return nil, &errHandshake{websocket.StatusProtocolError, "protocol error"}
	}
	minRev, err := intField(h, "api_min_revision")
	if err != nil {
		return nil, &errHandshake{websocket.StatusProtocolError, "protocol error"}
	}
	if minRev > rex.APIRevision {
		return nil, &errHandshake{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: prexy supports up to %d, update prexy", rex.APIRevision)}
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

// serverMessage is a response or an event from the upstream. Messages for the
// client are rebuilt from it, so only these fields ever pass.
type serverMessage struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Seq     *int64          `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// failed reports whether a response carries an error.
func (m *serverMessage) failed() bool {
	return len(m.Error) > 0 && string(m.Error) != "null"
}

// serverToClient passes nothing to the client until the upstream has sent a
// valid welcome, which must be its first message and its only welcome.
func (r *relay) serverToClient(ctx context.Context) error {
	welcomed := false
	for {
		typ, data, err := r.server.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			continue
		}
		var out []byte
		if welcomed {
			out, err = r.fromServer(ctx, data)
		} else {
			out, err = r.welcome(data)
			welcomed = true
		}
		if err != nil {
			return err
		}
		if out != nil {
			if err := r.client.Write(ctx, websocket.MessageText, out); err != nil {
				return err
			}
		}
	}
}

// fromServer handles one message after the welcome. It returns the message
// to send the client, if any, or an error that ends the connection.
func (r *relay) fromServer(ctx context.Context, data []byte) ([]byte, error) {
	var m serverMessage
	if err := decodeMessage(data, &m); err != nil {
		return r.unreadable(ctx, data, err), nil
	}
	switch m.Type {
	case "welcome":
		return nil, &errHandshake{websocket.StatusProtocolError, "the host sent a second welcome"}
	case "response":
		return r.response(ctx, &m), nil
	case "event":
		return r.event(ctx, &m), nil
	}
	r.log.Warn("dropped unknown message from upstream", "upstream", r.up.cfg.Name, "type", m.Type)
	return nil, nil
}

// unreadable handles a message that decodeMessage did not accept. Nothing of
// it reaches the client. So that neither side waits, prexy refuses a request
// the message makes of the client, and fails the client request it answers.
func (r *relay) unreadable(ctx context.Context, data []byte, cause error) []byte {
	r.log.Warn("dropped malformed message from upstream", "upstream", r.up.cfg.Name, "err", cause)
	// Read leniently from here on: this only finds whom to tell.
	var m serverMessage
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	switch m.Type {
	case "event":
		r.refuseUnread(ctx, m.Payload)
		r.drop(&m)
	case "response":
		return r.failResponse(m.ID)
	}
	return nil
}

// failResponse answers a client request whose response prexy can't pass on.
func (r *relay) failResponse(upID string) []byte {
	r.agentReqs.Delete(upID)
	r.actionReqs.Delete(upID)
	id, ok := strings.CutPrefix(upID, clientIDPrefix)
	if !ok {
		return nil
	}
	return r.localError(id, codeInternal, 502, fmt.Sprintf("prexy could not read the answer of host %q and dropped it.", r.up.cfg.Name))
}

// encode marshals a message prexy built from values it validated. That fails
// only on a bug, and then nothing is sent.
func (r *relay) encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		r.log.Error("could not encode a message", "upstream", r.up.cfg.Name, "err", err)
		return nil
	}
	return b
}

// welcomeMessage holds every welcome field of API revision 31. The client's
// welcome is rebuilt from it without the ways around prexy: carriers (such as
// QUIC on another port), optional features, and fields prexy doesn't know.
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
// settles on the API revision prexy understands. Any other revision has
// shapes prexy's checks were not written for.
func (r *relay) welcome(data []byte) ([]byte, error) {
	var w welcomeMessage
	if err := decodeMessage(data, &w); err != nil || w.Type != "welcome" || w.Protocol != rex.ControlSubprotocol {
		return nil, &errHandshake{websocket.StatusProtocolError, "the host did not start with a valid welcome"}
	}
	if w.APIRevision != rex.APIRevision {
		return nil, &errHandshake{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: prexy needs %d, the connection uses %d", rex.APIRevision, w.APIRevision)}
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

// clientSeq maps an upstream seq to the client's numbering, which leaves out
// the events prexy dropped so the client still sees no gaps.
func (r *relay) clientSeq(up int64) int64 {
	n := sort.Search(len(r.dropped), func(i int) bool { return r.dropped[i] > up })
	return up - int64(n)
}

// drop records that an event is not delivered.
func (r *relay) drop(m *serverMessage) {
	if m.Seq != nil {
		r.dropped = append(r.dropped, *m.Seq)
	}
}

func (r *relay) response(ctx context.Context, m *serverMessage) []byte {
	upID := m.ID
	if strings.HasPrefix(upID, proxyIDPrefix) {
		if m.failed() {
			r.log.Warn("upstream rejected prexy's reply", "upstream", r.up.cfg.Name, "error", string(m.Error))
		}
		return nil
	}
	orig, ok := strings.CutPrefix(upID, clientIDPrefix)
	if !ok {
		r.log.Warn("dropped response with unknown id", "upstream", r.up.cfg.Name)
		return nil
	}
	if m.Seq == nil {
		r.log.Warn("dropped response without seq", "upstream", r.up.cfg.Name)
		return r.failResponse(upID)
	}
	seq := r.clientSeq(*m.Seq)
	m.ID, m.Seq = orig, &seq
	if _, isAgent := r.agentReqs.LoadAndDelete(upID); isAgent && !m.failed() {
		var p struct {
			BlockID string `json:"block_id"`
		}
		if err := decode(m.Payload, &p); err != nil || checkID(p.BlockID, "block") != nil {
			// The client must not take a tunnel for created that prexy will not serve.
			r.log.Warn("dropped malformed answer to an SSH agent forward", "upstream", r.up.cfg.Name)
			return r.failResponse(upID)
		}
		r.up.agentBlocks.add(r.me(), p.BlockID)
		r.log.Info("SSH agent forward created", "upstream", r.up.cfg.Name, "block", p.BlockID, "client", r.me())
	}
	if _, isAction := r.actionReqs.LoadAndDelete(upID); isAction && m.Payload != nil {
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

// queuedAction is one entry of client_actions.
type queuedAction struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// filterActionResult checks every client action queued in a client.action
// result against the upstream's permissions, and maps ordered_after back to
// the client's request id. The result is rebuilt: an allowed action carries
// the name and arguments prexy checked, and the others are left out. It
// returns nil for a result it can't read.
func (r *relay) filterActionResult(ctx context.Context, payload json.RawMessage) json.RawMessage {
	var p actionResult
	if err := decode(payload, &p); err != nil {
		r.log.Warn("dropped malformed client.action result", "upstream", r.up.cfg.Name, "err", err)
		return nil
	}
	p.OrderedAfter, _ = strings.CutPrefix(p.OrderedAfter, clientIDPrefix)
	kept := []json.RawMessage{}
	for _, q := range p.ClientActions {
		var a queuedAction
		if err := decode(q, &a); err != nil {
			r.log.Warn("removed malformed queued client action", "upstream", r.up.cfg.Name, "err", err)
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, decideTimeout)
		v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: a.Action, Args: a.Args})
		cancel()
		if !v.Allowed() {
			r.log.Warn("removed queued client action", "upstream", r.up.cfg.Name, "action", a.Action, "code", v.Code, "reason", v.Message)
			continue
		}
		if b := r.encode(queuedAction{Action: a.Action, Args: v.Args}); b != nil {
			r.log.Info("allowed queued client action", "upstream", r.up.cfg.Name, "action", a.Action)
			kept = append(kept, b)
		}
	}
	p.ClientActions = kept
	return r.encode(p)
}

// event decides whether an event reaches the client, and renumbers it.
func (r *relay) event(ctx context.Context, m *serverMessage) []byte {
	if m.Seq == nil {
		r.log.Warn("dropped event without seq", "upstream", r.up.cfg.Name)
		r.refuseUnread(ctx, m.Payload)
		return nil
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
			r.log.Warn("dropped event", "upstream", r.up.cfg.Name, "event", name)
		}
		r.drop(m)
		return nil
	}
	seq := r.clientSeq(*m.Seq)
	r.lastSeq.Store(seq)
	return r.encode(serverMessage{Type: "event", Seq: &seq, Payload: payload})
}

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
		r.log.Warn("dropped malformed client_perform_requested", "upstream", r.up.cfg.Name, "err", err)
		r.refuseUnread(ctx, payload)
		return nil
	}
	p := ev.Payload
	dctx, cancel := context.WithTimeout(ctx, decideTimeout)
	v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: p.Action, Args: p.Args, SessionID: p.SessionID, BlockID: p.BlockID})
	cancel()
	attrs := []any{
		"upstream", r.up.cfg.Name, "action", p.Action, "origin", p.Origin,
		"requester", who.ClientID, "requester_name", who.Info.Name,
		"principal", who.Principal.Kind + ":" + who.Principal.Display,
	}
	if !v.Allowed() {
		r.log.Warn("refused client action", append(attrs, "code", v.Code, "reason", v.Message)...)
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
	r.log.Info("allowed client action", attrs...)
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
		r.log.Warn("dropped malformed client_call_requested", "upstream", r.up.cfg.Name, "err", err)
		r.refuseUnread(ctx, payload)
		return
	}
	r.log.Warn("refused cross-server call", "upstream", r.up.cfg.Name, "server", ev.Payload.Server, "method", ev.Payload.Method)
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

// noteOwnerChange follows a block_owner_changed event. When this client
// becomes the owner of an SSH agent tunnel created through prexy, such as a
// forwarder that reconnected as a new client and claimed its tunnel again with
// session.own_block, the tunnel's connection requests are allowed for it too.
// It returns false for an event it can't read, which is then dropped.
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
	if !r.up.agentBlocks.has(me, p.BlockID) && r.up.agentBlocks.adopt(me, p.BlockID) {
		r.log.Info("SSH agent forward taken over", "upstream", r.up.cfg.Name, "block", p.BlockID, "client", me)
	}
	return true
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
	if decode(payload, &ev) != nil {
		return false
	}
	be := ev.Payload.Event.Payload
	me := r.me()
	return r.up.cfg.Allows("ssh-agent") && me != "" && be.Payload.Client == me && r.up.agentBlocks.has(me, be.BlockID)
}
