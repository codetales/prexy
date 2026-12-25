package proxy

import (
	"errors"
	"strconv"
	"strings"
	"sync"
)

// Request tracking. prexy remembers every request it passes to the upstream
// until its response arrives, so that a response reaches the client only if
// the client is waiting for it, only once, and after the checks its request
// calls for. A response to anything else is dropped.

// Request IDs on the upstream connection carry a prefix, so prexy's own
// requests (client.reply refusals) can never collide with the client's.
const (
	clientIDPrefix = "c"
	proxyIDPrefix  = "p"
)

const (
	// maxPendingRequests bounds the client requests of one connection that
	// wait for a response. An upstream that never answers would otherwise
	// decide how much prexy keeps. The client's own requests number a
	// handful at a time, so only a stuck upstream reaches the limit; a
	// request beyond it is answered by prexy with an error and not passed on.
	maxPendingRequests = 1024
	// maxProxyReplies bounds the client.reply requests of prexy's own that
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

// proxyReplies holds the ids of prexy's own requests that wait for a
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

// take reports whether id is a request of prexy's that waits, and removes it.
func (p *proxyReplies) take(id string) bool {
	rest, _ := strings.CutPrefix(id, proxyIDPrefix)
	n, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || !p.waiting[n] || proxyIDPrefix+strconv.FormatInt(n, 10) != id {
		return false
	}
	delete(p.waiting, n)
	return true
}
