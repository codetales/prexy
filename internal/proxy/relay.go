package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/rex"
)

// decideTimeout bounds one authorization, including the queries it makes.
const decideTimeout = 5 * time.Second

// relay joins one native-client control connection to one upstream control connection.
type relay struct {
	up     *upstream
	client *websocket.Conn
	server *websocket.Conn
	log    *slog.Logger

	// reqs holds the client's requests that wait for a response.
	reqs pendingRequests
	// clientID is the client this connection serves, from the welcome.
	clientID atomic.Value
	// lastSeq is the seq of the last event sent to the client, for responses prexy makes itself.
	lastSeq atomic.Int64

	// Server-to-client state, touched only by serverToClient.
	seqs    seqMap       // translates the upstream's seqs to the client's
	replies proxyReplies // prexy's own requests that wait for a response
}

// closeError is a reason for prexy to end the connection with a close status
// for the client: a hello or a welcome it can't accept, or a message that
// breaks a rule of the protocol prexy depends on. Whoever returns one logs it.
type closeError struct {
	status websocket.StatusCode
	reason string
}

func (e *closeError) Error() string { return e.reason }

// warn logs something the upstream made prexy drop or refuse, and note
// something prexy allowed it. Both are limited per upstream, each on its own,
// so that a flood of one kind can't fill the log or hide the other.
func (r *relay) warn(msg string, args ...any) {
	r.up.dropLog.log(r.log.Warn, msg, append([]any{"upstream", r.up.cfg.Name}, args...)...)
}

func (r *relay) note(msg string, args ...any) {
	r.up.allowLog.log(r.log.Info, msg, append([]any{"upstream", r.up.cfg.Name}, args...)...)
}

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
		var ce *closeError
		if errors.As(err, &ce) {
			// prexy ends it: the client is told why, and the upstream is dropped.
			finish("client", err, r.client, r.server)
			return
		}
		finish("client", err, r.server, r.client)
	}()
	err := r.serverToClient(ctx)
	finish("server", err, r.client, r.server)
	r.up.dropLog.flush(r.log.Warn, "log lines about dropped and refused messages were left out", "upstream", r.up.cfg.Name)
	r.up.allowLog.flush(r.log.Info, "log lines about allowed client actions were left out", "upstream", r.up.cfg.Name)
}

// endLike ends conn the way the other side ended: with the same close status,
// or abruptly if there was no close frame.
func endLike(err error, conn *websocket.Conn) {
	var end *closeError
	if errors.As(err, &end) {
		conn.Close(end.status, end.reason)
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
				r.log.Warn("refused client hello", "upstream", r.up.cfg.Name, "reason", err)
				return err
			}
		} else {
			var reply []byte
			if data, reply, err = r.rewriteRequest(data); err != nil {
				return err
			} else if reply != nil {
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
		return nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
	minRev, err := intField(h, "api_min_revision")
	if err != nil {
		return nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
	if minRev > rex.APIRevision {
		return nil, &closeError{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: prexy supports up to %d, update prexy", rex.APIRevision)}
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

// rewriteRequest prefixes the request id, records the request as waiting for
// its response, strips the cross-server fields of client.action, and checks
// requests that create an SSH agent tunnel. If it answers a request itself,
// it returns that response as reply. Messages it can't parse, or without an
// id, go through unchanged, so the server reports the protocol error as it
// would without prexy; no response to them can reach the client.
//
// Every request passed on is recorded, so one that can't be is not passed
// on: past maxPendingRequests prexy answers with an error, and an id that
// is still waiting ends the connection, as the server would. Two requests
// with one id would leave it open which response answers which, and so
// whether a client.action result gets filtered.
func (r *relay) rewriteRequest(data []byte) (out, reply []byte, err error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil {
		return data, nil, nil
	}
	var id, method string
	if json.Unmarshal(m["id"], &id) != nil || id == "" {
		return data, nil, nil
	}
	json.Unmarshal(m["method"], &method)
	upID := clientIDPrefix + id
	m["id"], _ = json.Marshal(upID)
	kind := requestPlain
	if method == "session.new_block" {
		if p, ok := agentTunnelRequest(m["payload"]); ok {
			if !r.up.cfg.Allows("ssh-agent") {
				r.log.Warn("refused SSH agent forward", "upstream", r.up.cfg.Name)
				return nil, r.localError(id, codeRefused, 403, fmt.Sprintf("prexy does not permit host %q to use your SSH agent; nothing was done.", r.up.cfg.Name)), nil
			}
			// The owner's local agent path is for display only; keep it private.
			m["payload"] = p
			kind = requestAgent
		}
	}
	if method == "client.action" {
		kind = requestAction
		var p map[string]json.RawMessage
		if json.Unmarshal(m["payload"], &p) == nil && (p["servers"] != nil || p["server"] != nil) {
			delete(p, "servers")
			delete(p, "server")
			m["payload"], _ = json.Marshal(p)
			r.log.Info("stripped cross-server fields from client.action", "upstream", r.up.cfg.Name)
		}
	}
	if out, err = json.Marshal(m); err != nil {
		return nil, r.localError(id, codeInternal, 500, "prexy could not pass the request on; nothing was done."), nil
	}
	switch err := r.reqs.add(upID, kind); err {
	case nil:
		return out, nil, nil
	case errTooManyRequests:
		r.log.Warn("refused a client request: too many wait for the upstream's response", "upstream", r.up.cfg.Name, "limit", maxPendingRequests, "method", truncate(method, 64))
		return nil, r.localError(id, codeConflict, 409, fmt.Sprintf("prexy: %d requests are waiting for an answer from host %q, which is the most it tracks; nothing was done.", maxPendingRequests, r.up.cfg.Name)), nil
	default:
		r.log.Warn("closed the connection: the client reused the id of a request that waits for its response", "upstream", r.up.cfg.Name)
		return nil, nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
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
			if out, err = r.welcome(data); err != nil {
				r.log.Warn("refused upstream welcome", "upstream", r.up.cfg.Name, "reason", err)
			}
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
		err := &closeError{websocket.StatusProtocolError, "the host sent a second welcome"}
		r.log.Warn("refused upstream welcome", "upstream", r.up.cfg.Name, "reason", err)
		return nil, err
	case "response":
		return r.response(ctx, &m), nil
	case "event":
		return r.event(ctx, &m)
	}
	r.warn("dropped unknown message from upstream", "type", truncate(m.Type, 64))
	return nil, nil
}

// unreadable handles a message that decodeMessage did not accept. Nothing of
// it reaches the client. So that neither side waits, prexy refuses a request
// the message makes of the client, and fails the client request it answers.
func (r *relay) unreadable(ctx context.Context, data []byte, cause error) []byte {
	r.warn("dropped malformed message from upstream", "err", cause)
	// Read leniently from here on: this only finds whom to tell.
	var m serverMessage
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	switch m.Type {
	case "event":
		// Its seq, if it has one, shows as a gap before the next event.
		r.refuseUnread(ctx, m.Payload)
	case "response":
		if _, ok := r.reqs.take(m.ID); ok {
			return r.failResponse(m.ID)
		}
	}
	return nil
}

// failResponse answers a client request, which the caller took from r.reqs,
// whose response prexy can't pass on.
func (r *relay) failResponse(upID string) []byte {
	id := strings.TrimPrefix(upID, clientIDPrefix)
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
		return nil, &closeError{websocket.StatusProtocolError, "the host did not start with a valid welcome"}
	}
	if w.APIRevision != rex.APIRevision {
		return nil, &closeError{websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: prexy needs %d, the connection uses %d", rex.APIRevision, w.APIRevision)}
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
			// Without a client ID from the welcome there is no one to serve it for.
			r.warn("dropped answer to an SSH agent forward: prexy could not record the tunnel", "block", p.BlockID, "client", truncate(r.me(), 64))
			return r.failResponse(upID)
		}
		r.log.Info("SSH agent forward created", "upstream", r.up.cfg.Name, "block", p.BlockID, "client", r.me())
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
		r.warn("dropped malformed client.action result", "err", err)
		return nil
	}
	p.OrderedAfter, _ = strings.CutPrefix(p.OrderedAfter, clientIDPrefix)
	kept := []json.RawMessage{}
	for _, q := range p.ClientActions {
		var a queuedAction
		if err := decode(q, &a); err != nil {
			r.warn("removed malformed queued client action", "err", err)
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, decideTimeout)
		v := r.up.auth.Decide(dctx, r.up.cfg, ActionRequest{Action: a.Action, Args: a.Args})
		cancel()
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

// truncate shortens a string from the upstream for the log.
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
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
