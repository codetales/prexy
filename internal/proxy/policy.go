package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codetales/prexy/internal/config"
)

// Refusal codes, as Rex's client.reply defines them.
const (
	codeRefused    = "refused"
	codeBadRequest = "bad_request"
	codeNotFound   = "not_found"
	codeConflict   = "conflict"
	codeInternal   = "internal"
)

// Verdict is the outcome of an authorization check. The zero Verdict denies:
// only allow makes one that permits an action.
type Verdict struct {
	allowed bool
	// Code and Message say why the action was denied.
	Code    string
	Message string
	// Args are an allowed action's arguments, rebuilt from the values that
	// were checked. The client is sent these, never the upstream's own bytes.
	Args json.RawMessage
	// Peers says, for the log, how current prexy's knowledge of each other
	// upstream's sessions was when it decided, such as "b=live c=cached(41s)".
	// It is empty for a decision that didn't depend on them.
	Peers string
}

// Allowed reports whether the verdict permits the action.
func (v Verdict) Allowed() bool { return v.allowed }

// logged returns attrs for a log line about the verdict, with Peers if set.
func (v Verdict) logged(attrs ...any) []any {
	if v.Peers != "" {
		attrs = append(attrs, "peers", v.Peers)
	}
	return attrs
}

// allow permits an action with the arguments args, which json.Marshal must accept.
func allow(args any) Verdict {
	b, err := json.Marshal(args)
	if err != nil {
		return deny(codeInternal, "prexy could not encode the arguments; nothing was done.")
	}
	return Verdict{allowed: true, Args: b}
}

// deny refuses an action with one of the refusal codes.
func deny(code, format string, a ...any) Verdict {
	return Verdict{Code: code, Message: fmt.Sprintf(format, a...)}
}

// ActionRequest is a client action an upstream asks the native client to perform.
type ActionRequest struct {
	Action string
	Args   json.RawMessage
	// SessionID and BlockID are the request's envelope, which the server does not check.
	SessionID string
	BlockID   string
}

// ErrUnreachable is the error, or wrapped in the error, of an Inspector
// query that could not connect to the upstream. Any other error means the
// upstream was reached and didn't answer usefully.
var ErrUnreachable = errors.New("upstream unreachable")

// Inspector reads an upstream's state over a connection of prexy's own.
type Inspector interface {
	Sessions(ctx context.Context, upstream string) ([]string, error)
	Windows(ctx context.Context, upstream, sessionID string) ([]string, error)
	Blocks(ctx context.Context, upstream, sessionID string) ([]string, error)
}

// actionSpec is one entry of the permission table: the permission that
// enables an action, and its argument and host-scope check.
type actionSpec struct {
	permission string
	check      func(ctx context.Context, a *Authorizer, up *config.Upstream, req ActionRequest) Verdict
}

// actions is the permission table. An action not listed here is never
// performed for an upstream. A new permission is a new entry here.
var actions = map[string]actionSpec{
	"session.select": {permission: "session.select", check: checkSessionSelect},
}

// The time one decision may take, and how it is shared out. The requester
// and the other upstreams are untrusted and each has a part of its own, so
// that none can use up the time prexy needs to ask another: a slow requester
// leaves every other upstream its full time to answer. The parts for the
// listings add up to less than the whole; the rest is for the session's
// windows and blocks. A decision that is not made within the whole is a
// refusal, whatever was found until then.
const (
	// decideTimeout bounds one authorization, including the queries it makes.
	decideTimeout = 5 * time.Second
	// ownTimeout bounds how long the requester may take to list its sessions.
	ownTimeout = 2 * time.Second
	// peerTimeout bounds how long each other upstream may take to list its
	// sessions. They are asked at the same time.
	peerTimeout = 2 * time.Second
)

// Authorizer decides whether an upstream may have the native client perform an action.
type Authorizer struct {
	upstreams []*config.Upstream
	inspect   Inspector
	// decideTimeout, ownTimeout and peerTimeout are the constants of the
	// same names, except in tests.
	decideTimeout, ownTimeout, peerTimeout time.Duration

	now func() time.Time // time.Now, except in tests

	mu    sync.Mutex
	known map[string]*inventory // by upstream name
	spent map[string]*lookups   // by upstream name
}

// Each decision that gets as far as asking the upstreams opens a connection
// to the requester and to every other upstream, which for a command upstream
// is a process each. The requester decides how many decisions there are, so
// they are limited for each requester: decideBurst at once, which covers
// what a person or a script asks for, then one every decideEvery. A request
// past that is refused without a query. Nothing is cached to save queries:
// every decision that is made asks every upstream anew.
const (
	decideBurst = 32
	decideEvery = time.Second
)

// lookups is the token bucket of one upstream's decisions.
type lookups struct {
	spent int       // decisions made and not yet earned back
	last  time.Time // when spent was last brought up to date
}

// mayAsk takes one of the requester's decisions, and reports false if it
// has none left.
func (a *Authorizer) mayAsk(requester string) bool {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.spent[requester]
	if l == nil {
		l = &lookups{last: now}
		a.spent[requester] = l
	}
	if earned := int(now.Sub(l.last) / decideEvery); earned >= l.spent {
		l.spent, l.last = 0, now
	} else {
		l.spent, l.last = l.spent-earned, l.last.Add(time.Duration(earned)*decideEvery)
	}
	if l.spent >= decideBurst {
		return false
	}
	l.spent++
	return true
}

// NewAuthorizer builds an Authorizer over all configured upstreams.
func NewAuthorizer(ups []*config.Upstream, inspect Inspector) *Authorizer {
	return &Authorizer{
		upstreams: ups, inspect: inspect,
		decideTimeout: decideTimeout, ownTimeout: ownTimeout, peerTimeout: peerTimeout,
		now: time.Now, known: map[string]*inventory{}, spent: map[string]*lookups{},
	}
}

// Decide authorizes one action request from upstream up, within
// decideTimeout or the time ctx leaves, whichever is less.
func (a *Authorizer) Decide(ctx context.Context, up *config.Upstream, req ActionRequest) Verdict {
	spec, ok := actions[req.Action]
	if !ok || !up.Allows(spec.permission) {
		return deny(codeRefused, "prexy does not permit host %q to perform %s on this computer; nothing was done.", up.Name, safeName(req.Action))
	}
	ctx, cancel := context.WithTimeout(ctx, a.decideTimeout)
	defer cancel()
	v := spec.check(ctx, a, up, req)
	if !v.Allowed() && v.Code == "" {
		// A check that returned no verdict has not approved anything.
		return deny(codeInternal, "prexy could not decide on %s; nothing was done.", safeName(req.Action))
	}
	// Checked after every lookup: a decision that ran out of time is never
	// an allow. A lookup that the time cut short may have answered with an
	// error that reads like a host being offline, or not at all.
	if v.Allowed() && outOfTime(ctx) {
		late := deny(codeInternal, "prexy ran out of time deciding on %s; nothing was done.", safeName(req.Action))
		late.Peers = v.Peers
		return late
	}
	return v
}

// outOfTime reports whether ctx has ended or its deadline has passed. The
// clock is asked as well as ctx: a context reports its deadline a moment
// after it passes, and in that moment a lookup that set the deadline on its
// connection may already have failed for it.
func outOfTime(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

func safeName(s string) string {
	if len(s) > 64 {
		s = s[:64] + "…"
	}
	return fmt.Sprintf("%q", s)
}

// strictObject decodes args as a JSON object whose keys are all in allowed,
// each at most once. null and a missing value count as an empty object.
func strictObject(args json.RawMessage, allowed ...string) (map[string]json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	t := bytes.TrimSpace(args)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return obj, nil
	}
	if t[0] != '{' {
		return nil, fmt.Errorf("arguments must be an object")
	}
	if err := uniqueKeys(t); err != nil {
		return nil, fmt.Errorf("arguments must be an object without repeated keys")
	}
	if err := json.Unmarshal(t, &obj); err != nil {
		return nil, fmt.Errorf("arguments must be an object")
	}
	for k := range obj {
		ok := false
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return nil, fmt.Errorf("unexpected argument %s", safeName(k))
		}
	}
	return obj, nil
}

// idArg reads an optional Rex ID of the given kind ("session", "window").
func idArg(obj map[string]json.RawMessage, key, kind string, required bool) (string, error) {
	raw, ok := obj[key]
	if !ok {
		if required {
			return "", fmt.Errorf("%s is required", key)
		}
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s must be a string", key)
	}
	if err := checkID(s, kind); err != nil {
		return "", fmt.Errorf("%s %w", key, err)
	}
	return s, nil
}

// checkID accepts kind:<id> with a short printable ASCII id.
func checkID(s, kind string) error {
	rest, ok := strings.CutPrefix(s, kind+":")
	if !ok || rest == "" || len(s) > 128 {
		return fmt.Errorf("must be a %s ID", kind)
	}
	for _, r := range rest {
		if !(r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return fmt.Errorf("must be a %s ID", kind)
		}
	}
	return nil
}

func checkSessionSelect(ctx context.Context, a *Authorizer, up *config.Upstream, req ActionRequest) Verdict {
	invalid := func(err error) Verdict {
		return deny(codeBadRequest, "prexy: invalid arguments for session.select: %v; nothing was done.", err)
	}
	obj, err := strictObject(req.Args, "session_id", "window_id")
	if err != nil {
		return invalid(err)
	}
	sid, err := idArg(obj, "session_id", "session", true)
	if err != nil {
		return invalid(err)
	}
	wid, err := idArg(obj, "window_id", "window", false)
	if err != nil {
		return invalid(err)
	}
	scope := a.scopeSession(ctx, up, req, sid, wid)
	if !scope.Allowed() {
		return scope
	}
	args := map[string]string{"session_id": sid}
	if wid != "" {
		args["window_id"] = wid
	}
	v := allow(args)
	v.Peers = scope.Peers
	return v
}

// scopeSession checks that sessionID (and windowID and the envelope, if set)
// belong to upstream up and to no other upstream prexy knows. It allows
// without arguments, which are the caller's to set.
//
// The session must be in the list upstream up gives now, within ownTimeout.
// For the other upstreams, see checkPeers.
func (a *Authorizer) scopeSession(ctx context.Context, up *config.Upstream, req ActionRequest, sessionID, windowID string) Verdict {
	if req.SessionID != "" && checkID(req.SessionID, "session") != nil ||
		req.BlockID != "" && checkID(req.BlockID, "block") != nil {
		return deny(codeBadRequest, "prexy: the request names a malformed session or block; nothing was done.")
	}
	if req.BlockID != "" && req.SessionID == "" {
		return deny(codeBadRequest, "prexy: the request names a block without its session; nothing was done.")
	}
	if !a.mayAsk(up.Name) {
		return deny(codeRefused, "prexy: host %q asked for too many actions in a short time. Try again in a moment; nothing was done.", up.Name)
	}
	octx, cancel := context.WithTimeout(ctx, a.ownTimeout)
	own, err := a.listSessions(octx, up.Name)
	cancel()
	if err != nil {
		return deny(codeInternal, "prexy could not list the sessions of host %q; nothing was done.", up.Name)
	}
	a.record(up.Name, own)
	var ids []string
	for _, sid := range []string{sessionID, req.SessionID} {
		if sid == "" {
			continue
		}
		if !contains(own, sid) {
			return deny(codeRefused, "prexy: that session is not a session of host %q; nothing was done.", up.Name)
		}
		ids = append(ids, sid)
	}
	peers := a.checkPeers(ctx, up, ids)
	if !peers.Allowed() {
		return peers
	}
	if windowID != "" {
		wins, err := a.inspect.Windows(ctx, up.Name, sessionID)
		if err != nil {
			return deny(codeInternal, "prexy could not read the session's windows; nothing was done.")
		}
		if !contains(wins, windowID) {
			return deny(codeNotFound, "prexy: that window does not exist in the session; nothing was done.")
		}
	}
	if req.BlockID != "" {
		blocks, err := a.inspect.Blocks(ctx, up.Name, req.SessionID)
		if err != nil {
			return deny(codeInternal, "prexy could not read the session's blocks; nothing was done.")
		}
		if !contains(blocks, req.BlockID) {
			return deny(codeRefused, "prexy: that block is not in a session of host %q; nothing was done.", up.Name)
		}
	}
	return peers
}

// peerState says how current prexy's knowledge of another upstream's sessions
// is when it decides whether a session could be that upstream's.
type peerState int

const (
	// peerLive: the upstream listed its sessions for this decision.
	peerLive peerState = iota
	// peerCached: the upstream could not be reached now, and listed its
	// sessions earlier. Sessions it has made since are not known.
	peerCached
	// peerUnknown: the upstream could not be reached now and has never
	// listed its sessions. That is not an upstream without sessions.
	peerUnknown
	// peerInvalid: the upstream was reached and did not give a list prexy
	// can use, such as a malformed or overlong one, or none in time. Or it
	// was not reached and did not have its full time to answer: then
	// nothing says that it is offline.
	peerInvalid
)

// inventoryFresh is how old the last listing of an upstream that can't be
// reached may be and still count as its sessions: long enough to ride out a
// dropped connection or a restart, short enough that what is not known is
// only the sessions it made in the last two minutes. prexy lists an
// upstream's sessions only for a decision, so after a quiet spell the last
// listing is older than this, and an upstream that is unreachable then is
// refused for at once.
const inventoryFresh = 2 * time.Minute

// peer is what one decision knows of another upstream's sessions.
type peer struct {
	up    *config.Upstream
	state peerState
	age   time.Duration // for peerCached: since the upstream last listed its sessions
	err   error         // why it is not peerLive
}

// String describes the peer for the log.
func (p peer) String() string {
	switch p.state {
	case peerLive:
		return p.up.Name + "=live"
	case peerCached:
		return fmt.Sprintf("%s=cached(%s)", p.up.Name, p.age.Round(time.Second))
	case peerUnknown:
		return p.up.Name + "=unknown"
	}
	return p.up.Name + "=invalid"
}

// usable reports whether what prexy knows of the peer's sessions is enough
// to decide on, and if not, why, as the end of a sentence about a session.
//
// A live listing is. A cached one is while it is fresh. Past that, and for
// an upstream never listed, the sessions it has now are not known, and prexy
// refuses unless the upstream is configured as one that may be offline: then
// it goes by the sessions listed last, if any. An upstream that was reached
// but gave no usable list is never passed over, so an overlong or malformed
// list can't make its sessions look like nobody's.
func (p peer) usable() (ok bool, why string) {
	switch p.state {
	case peerLive:
		return true, ""
	case peerCached:
		if p.age <= inventoryFresh || p.up.MayBeOffline {
			return true, ""
		}
		return false, fmt.Sprintf("host %q can't be reached, and prexy last saw its sessions %s ago", p.up.Name, p.age.Round(time.Second))
	case peerUnknown:
		if p.up.MayBeOffline {
			return true, ""
		}
		return false, fmt.Sprintf("host %q can't be reached, and prexy has not seen its sessions since it started", p.up.Name)
	}
	if errors.Is(p.err, errTooLong) {
		return false, fmt.Sprintf("host %q lists more sessions than prexy checks (%d)", p.up.Name, maxListedIDs)
	}
	if errors.Is(p.err, errNoTime) {
		return false, fmt.Sprintf("prexy ran out of time before host %q could list its sessions", p.up.Name)
	}
	return false, fmt.Sprintf("host %q did not give prexy a list of its sessions that it can use", p.up.Name)
}

// errNoTime is the error of a peer that could not be reached while the
// decision did not have peerTimeout left for it.
var errNoTime = errors.New("the decision ran out of time")

// peers asks every upstream but self for its sessions, at the same time and
// each within peerTimeout, records the answers, and returns what is now known
// of each.
//
// An upstream counts as unreachable, and so as one whose earlier listing may
// do, only if it had the whole of peerTimeout to answer. When ctx had less
// time than that left, or ended meanwhile, a failed connection says nothing
// about the upstream: it is peerInvalid, which always refuses. Otherwise
// whoever uses up the decision's time first, such as the requester, would
// make every other upstream look offline.
func (a *Authorizer) peers(ctx context.Context, self string) []peer {
	var wg sync.WaitGroup
	var peers []peer
	for _, u := range a.upstreams {
		if u.Name != self {
			peers = append(peers, peer{up: u})
		}
	}
	inTime := ctx.Err() == nil
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < a.peerTimeout {
		inTime = false
	}
	for i := range peers {
		wg.Add(1)
		go func(p *peer) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, a.peerTimeout)
			defer cancel()
			ids, err := a.listSessions(cctx, p.up.Name)
			if err == nil {
				a.record(p.up.Name, ids)
			}
			p.err = err
		}(&peers[i])
	}
	wg.Wait()
	inTime = inTime && !outOfTime(ctx)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range peers {
		p := &peers[i]
		inv := a.known[p.up.Name]
		switch {
		case p.err == nil:
			p.state = peerLive
		case !errors.Is(p.err, ErrUnreachable):
			p.state = peerInvalid
		case !inTime:
			p.state, p.err = peerInvalid, errNoTime
		case inv == nil:
			p.state = peerUnknown
		default:
			p.state, p.age = peerCached, now.Sub(inv.listed)
		}
	}
	return peers
}

// checkPeers checks that no other upstream has a session with one of ids,
// which upstream up lists as its own. It refuses when it can't tell: see
// peer.usable. It allows without arguments, like scopeSession. Either way
// the verdict says how each peer was checked.
func (a *Authorizer) checkPeers(ctx context.Context, up *config.Upstream, ids []string) Verdict {
	peers := a.peers(ctx, up.Name)
	v := a.judgePeers(up, peers, ids)
	for i, p := range peers {
		if i > 0 {
			v.Peers += " "
		}
		v.Peers += p.String()
	}
	return v
}

func (a *Authorizer) judgePeers(up *config.Upstream, peers []peer, ids []string) Verdict {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range peers {
		if ok, why := p.usable(); !ok {
			return deny(codeRefused, "prexy can't tell whose that session is: %s; nothing was done.", why)
		}
		inv := a.known[p.up.Name]
		if inv == nil {
			continue // never listed, and configured as one that may be offline
		}
		if now.Before(inv.incompleteUntil) {
			// Some of the sessions it listed were forgotten, so whether
			// it had one of ids can't be told: refuse.
			return deny(codeRefused, "prexy can't tell whose that session is: host %q has listed more sessions than prexy remembers (%d). Try again later; nothing was done.", p.up.Name, maxKnownSessions)
		}
		for _, sid := range ids {
			if _, ok := inv.sessions[sid]; ok {
				return deny(codeRefused, "prexy: that session is not a session of host %q; nothing was done.", up.Name)
			}
		}
	}
	return allow(nil)
}

// listSessions asks an upstream for its sessions. A list longer than
// maxListedIDs is an error, whatever the Inspector made of it.
func (a *Authorizer) listSessions(ctx context.Context, upstream string) ([]string, error) {
	ids, err := a.inspect.Sessions(ctx, upstream)
	if err == nil && len(ids) > maxListedIDs {
		err = fmt.Errorf("%w: more than %d sessions", errTooLong, maxListedIDs)
	}
	if err != nil {
		return nil, err
	}
	return ids, nil
}

const (
	// maxKnownSessions bounds the session IDs remembered for one upstream:
	// those it lists now and those it listed before. The upstream issues
	// the IDs, so without a bound it decides how much prexy keeps. It is
	// four times the most one listing may hold (maxListedIDs), so the
	// current sessions always fit, with room for as many that came and went.
	maxKnownSessions = 4 * maxListedIDs
	// sessionRetention is how long a session ID is remembered after the
	// upstream first lists its sessions without it. IDs are never reused,
	// but a session can be missing for a while and come back under its ID,
	// such as while a restarted server restores its sessions.
	sessionRetention = time.Hour
)

// inventory is what prexy knows of one upstream's sessions. There is none
// for an upstream that has never listed them.
type inventory struct {
	// listed is when the upstream last listed its sessions.
	listed time.Time
	// sessions holds the IDs the upstream has listed, and for each when it
	// was first missing from a listing since; the zero time while listed.
	sessions map[string]time.Time
	// incompleteUntil is set when IDs were forgotten for lack of room, to
	// the time the last of them would have been forgotten anyway. Until
	// then the inventory can't show that a session is not the upstream's.
	incompleteUntil time.Time
}

// record takes in the sessions an upstream lists now. IDs it listed before
// are kept for sessionRetention. Past maxKnownSessions the IDs it no longer
// lists are forgotten, and the inventory counts as incomplete until they
// would have been forgotten anyway: forgetting an ID must not let another
// upstream claim it.
func (a *Authorizer) record(upstream string, ids []string) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	inv := a.known[upstream]
	if inv == nil {
		inv = &inventory{sessions: map[string]time.Time{}}
		a.known[upstream] = inv
	}
	inv.listed = now
	for id, missing := range inv.sessions {
		switch {
		case missing.IsZero():
			inv.sessions[id] = now // unless listed again below
		case now.Sub(missing) > sessionRetention:
			delete(inv.sessions, id)
		}
	}
	for _, id := range ids {
		inv.sessions[id] = time.Time{}
	}
	if len(inv.sessions) <= maxKnownSessions {
		return
	}
	for id, missing := range inv.sessions {
		if len(inv.sessions) <= maxKnownSessions {
			break
		}
		if !missing.IsZero() {
			delete(inv.sessions, id)
		}
	}
	inv.incompleteUntil = now.Add(sessionRetention)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
