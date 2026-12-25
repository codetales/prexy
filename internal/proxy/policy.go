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
}

// Allowed reports whether the verdict permits the action.
func (v Verdict) Allowed() bool { return v.allowed }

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
// performed for an upstream. Phase 2 adds entries here.
var actions = map[string]actionSpec{
	"session.select": {permission: "session.select", check: checkSessionSelect},
}

// Authorizer decides whether an upstream may have the native client perform an action.
type Authorizer struct {
	upstreams []*config.Upstream
	inspect   Inspector
	// timeout bounds how long other upstreams may take to list their sessions.
	peerTimeout time.Duration

	now func() time.Time // time.Now, except in tests

	mu    sync.Mutex
	known map[string]*inventory // by upstream name
}

// NewAuthorizer builds an Authorizer over all configured upstreams.
func NewAuthorizer(ups []*config.Upstream, inspect Inspector) *Authorizer {
	return &Authorizer{upstreams: ups, inspect: inspect, peerTimeout: 2 * time.Second, now: time.Now, known: map[string]*inventory{}}
}

// Decide authorizes one action request from upstream up.
func (a *Authorizer) Decide(ctx context.Context, up *config.Upstream, req ActionRequest) Verdict {
	spec, ok := actions[req.Action]
	if !ok || !up.Allows(spec.permission) {
		return deny(codeRefused, "prexy does not permit host %q to perform %s on this computer; nothing was done.", up.Name, safeName(req.Action))
	}
	v := spec.check(ctx, a, up, req)
	if !v.Allowed() && v.Code == "" {
		// A check that returned no verdict has not approved anything.
		return deny(codeInternal, "prexy could not decide on %s; nothing was done.", safeName(req.Action))
	}
	return v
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
	if v := a.scopeSession(ctx, up, req, sid, wid); !v.Allowed() {
		return v
	}
	args := map[string]string{"session_id": sid}
	if wid != "" {
		args["window_id"] = wid
	}
	return allow(args)
}

// scopeSession checks that sessionID (and windowID and the envelope, if set)
// belong to upstream up and to no other upstream prexy knows. It allows
// without arguments, which are the caller's to set.
func (a *Authorizer) scopeSession(ctx context.Context, up *config.Upstream, req ActionRequest, sessionID, windowID string) Verdict {
	if req.SessionID != "" && checkID(req.SessionID, "session") != nil ||
		req.BlockID != "" && checkID(req.BlockID, "block") != nil {
		return deny(codeBadRequest, "prexy: the request names a malformed session or block; nothing was done.")
	}
	if req.BlockID != "" && req.SessionID == "" {
		return deny(codeBadRequest, "prexy: the request names a block without its session; nothing was done.")
	}
	own, err := a.listSessions(ctx, up.Name)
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
	if v := a.checkPeers(ctx, up, ids); !v.Allowed() {
		return v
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
	return allow(nil)
}

// checkPeers checks that no other upstream has a session with one of ids,
// which upstream up lists as its own. Every other upstream is asked for its
// sessions now; one that doesn't answer is judged by the sessions it listed
// before. It allows without arguments, like scopeSession.
func (a *Authorizer) checkPeers(ctx context.Context, up *config.Upstream, ids []string) Verdict {
	var wg sync.WaitGroup
	errs := make([]error, len(a.upstreams))
	for i, u := range a.upstreams {
		if u.Name == up.Name {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, a.peerTimeout)
			defer cancel()
			ids, err := a.listSessions(cctx, u.Name)
			if err == nil {
				a.record(u.Name, ids)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, u := range a.upstreams {
		if u.Name == up.Name {
			continue
		}
		if errors.Is(errs[i], errTooLong) {
			// A list cut short would make its sessions look like nobody's.
			return deny(codeRefused, "prexy can't tell whose that session is: host %q lists more sessions than prexy checks (%d); nothing was done.", u.Name, maxListedIDs)
		}
		inv := a.known[u.Name]
		if inv == nil {
			continue
		}
		if now.Before(inv.incompleteUntil) {
			// Some of the sessions it listed were forgotten, so whether
			// it had one of ids can't be told: refuse.
			return deny(codeRefused, "prexy can't tell whose that session is: host %q has listed more sessions than prexy remembers (%d). Try again later; nothing was done.", u.Name, maxKnownSessions)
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

// inventory is what prexy knows of one upstream's sessions.
type inventory struct {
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
