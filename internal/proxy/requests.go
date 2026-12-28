package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/coder/websocket"
)

// Request tracking. Prexy remembers every request it passes to the upstream
// until its response arrives, so that a response reaches the client only if
// the client is waiting for it, only once, and after the checks its request
// calls for. A response to anything else is dropped.

// Request IDs on the upstream connection carry a prefix, so Prexy's own
// requests (client.reply refusals) can never collide with the client's.
const (
	clientIDPrefix = "c"
	proxyIDPrefix  = "p"
)

const (
	// maxPendingRequests bounds the client requests of one connection that
	// wait for a response. An upstream that never answers would otherwise
	// decide how much Prexy keeps. The client's own requests number a
	// handful at a time, so only a stuck upstream reaches the limit; a
	// request beyond it is answered by Prexy with an error and not passed on.
	maxPendingRequests = 1024
	// maxProxyReplies bounds the client.reply requests of Prexy's own that
	// wait for a response. Past it the oldest is forgotten, and its response
	// is then dropped like any other that nothing waits for. Nothing depends
	// on these responses: they are only logged.
	maxProxyReplies = 256
)

// requestKind says what the response to a client request needs.
type requestKind uint8

const (
	requestPlain  requestKind = iota + 1 // nothing more
	requestAction                        // client.action: its client_actions are filtered
	requestAgent                         // creates an SSH agent tunnel: its block is recorded
	requestBlock                         // creates another block: recorded as not an agent tunnel
)

var (
	errDuplicateRequest = errors.New("a request with this id is waiting for its response")
	errTooManyRequests  = errors.New("too many requests are waiting for a response")
)

// pendingRequests holds the client requests waiting for a response, by their
// upstream id. The zero value is ready to use.
type pendingRequests struct {
	mu sync.Mutex
	m  map[string]requestKind
}

// add records a request about to be passed on. It fails, recording nothing,
// for an id that is already waiting and at the limit.
func (p *pendingRequests) add(upID string, kind requestKind) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.m[upID]; ok {
		return errDuplicateRequest
	}
	if len(p.m) >= maxPendingRequests {
		return errTooManyRequests
	}
	if p.m == nil {
		p.m = map[string]requestKind{}
	}
	p.m[upID] = kind
	return nil
}

// take removes the request a response answers and returns its kind. ok is
// false if no request with that id is waiting.
func (p *pendingRequests) take(upID string) (kind requestKind, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	kind, ok = p.m[upID]
	delete(p.m, upID)
	return kind, ok
}

// proxyReplies holds the ids of Prexy's own requests that wait for a
// response. It is used by one goroutine.
type proxyReplies struct {
	next    int64
	waiting map[int64]bool
}

// add returns the id for a new request and records that it waits.
func (p *proxyReplies) add() string {
	if p.waiting == nil {
		p.waiting = map[int64]bool{}
	}
	p.next++
	p.waiting[p.next] = true
	delete(p.waiting, p.next-maxProxyReplies)
	return proxyIDPrefix + strconv.FormatInt(p.next, 10)
}

// take reports whether id is a request of Prexy's that waits, and removes it.
func (p *proxyReplies) take(id string) bool {
	rest, _ := strings.CutPrefix(id, proxyIDPrefix)
	n, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || !p.waiting[n] || proxyIDPrefix+strconv.FormatInt(n, 10) != id {
		return false
	}
	delete(p.waiting, n)
	return true
}

// rewriteRequest prefixes the request id, records the request as waiting for
// its response, strips the cross-server fields of client.action, checks
// requests that create an SSH agent tunnel, and notes the blocks the client
// claims. If it answers a request itself,
// it returns that response as reply. Messages it can't parse, or without an
// id, go through unchanged, so the server reports the protocol error as it
// would without Prexy; no response to them can reach the client.
//
// Every request passed on is recorded, so one that can't be is not passed
// on: past maxPendingRequests Prexy answers with an error, and an id that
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
	if method == "session.own_block" {
		r.claims.add(m["payload"])
	}
	if method == "session.new_block" {
		kind = requestBlock
		if p, ok := agentTunnelRequest(m["payload"]); ok {
			if !r.up.cfg.Allows("ssh-agent") {
				r.warn("refused SSH agent forward")
				return nil, r.localError(id, codeRefused, 403, fmt.Sprintf("Prexy does not permit upstream %q to use your SSH agent; nothing was done.", r.up.cfg.Name)), nil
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
			r.note("stripped cross-server fields from client.action")
		}
	}
	if out, err = json.Marshal(m); err != nil {
		return nil, r.localError(id, codeInternal, 500, "Prexy could not pass the request on; nothing was done."), nil
	}
	switch err := r.reqs.add(upID, kind); err {
	case nil:
		return out, nil, nil
	case errTooManyRequests:
		r.warn("refused a client request: too many wait for the upstream's response", "limit", maxPendingRequests, "method", truncate(method, 64))
		return nil, r.localError(id, codeConflict, 409, fmt.Sprintf("Prexy: %d requests are waiting for an answer from upstream %q, which is the most it tracks; nothing was done.", maxPendingRequests, r.up.cfg.Name)), nil
	default:
		r.warn("closed the connection: the client reused the id of a request that waits for its response")
		return nil, nil, &closeError{websocket.StatusProtocolError, "protocol error"}
	}
}

// localError builds an error response to a client request Prexy answers itself.
func (r *relay) localError(id, code string, status int, message string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": "response", "id": id, "seq": r.lastSeq.Load(),
		"error": map[string]any{"code": code, "message": message, "status": status},
	})
	return b
}

// failResponse answers a client request, which the caller took from r.reqs,
// whose response Prexy can't pass on.
func (r *relay) failResponse(upID string) []byte {
	id := strings.TrimPrefix(upID, clientIDPrefix)
	return r.localError(id, codeInternal, 502, fmt.Sprintf("Prexy could not read the answer of upstream %q and dropped it.", r.up.cfg.Name))
}
