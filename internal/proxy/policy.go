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
		return deny(codeInternal, "Prexy could not encode the arguments; nothing was done.")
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

// Inspector reads an upstream's state over a connection of Prexy's own.
type Inspector interface {
	Sessions(ctx context.Context, upstream string) ([]string, error)
	Windows(ctx context.Context, upstream, sessionID string) ([]string, error)
	Blocks(ctx context.Context, upstream, sessionID string) ([]string, error)
}

// actionSpec is one entry of the permission table: the permission that
// enables an action, and its argument and upstream-scope check.
type actionSpec struct {
	permission string
	check      func(ctx context.Context, a *Authorizer, up *config.Upstream, req ActionRequest) Verdict
}

// actions is the permission table. An action not listed here is never
// performed for an upstream. A new permission is a new entry here.
var actions = map[string]actionSpec{
	"session.select":  {permission: "session.select", check: checkSessionSelect},
	"client.url.open": {permission: "open", check: checkOpen},
}

// The time one decision may take. A decision that is not made within the
// whole is a refusal, whatever was found until then.
const (
	// decideTimeout bounds one authorization, including the queries it makes.
	decideTimeout = 5 * time.Second
	// ownTimeout bounds how long the requester may take to list its
	// sessions. The rest is for the session's windows and blocks.
	ownTimeout = 2 * time.Second
)

// Authorizer decides whether an upstream may have the native client perform an action.
type Authorizer struct {
	inspect  Inspector
	forwards sync.Map // forwardKey -> liveForward, supplied by local forwarders
	// decideTimeout and ownTimeout are the constants of the same names,
	// except in tests.
	decideTimeout, ownTimeout time.Duration

	now func() time.Time // time.Now, except in tests

	mu    sync.Mutex
	spent map[string]*lookups // by upstream name
}

// Each decision that gets as far as asking the requester opens connections
// to it, which for an upstream reached through a command is a process each.
// The requester decides how many decisions there are, so they are limited
// for each requester: decideBurst at once, which covers what a person or a
// script asks for, then one every decideEvery. A request past that is
// refused without a query. Nothing is cached to save queries: every decision
// that is made asks the requester anew.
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

// NewAuthorizer builds an Authorizer that reads the upstreams through inspect.
func NewAuthorizer(inspect Inspector) *Authorizer {
	return &Authorizer{
		inspect:       inspect,
		decideTimeout: decideTimeout, ownTimeout: ownTimeout,
		now: time.Now, spent: map[string]*lookups{},
	}
}

// Decide authorizes one action request from upstream up, within
// decideTimeout or the time ctx leaves, whichever is less.
func (a *Authorizer) Decide(ctx context.Context, up *config.Upstream, req ActionRequest) Verdict {
	spec, ok := actions[req.Action]
	if !ok || !up.Allows(spec.permission) {
		return deny(codeRefused, "Prexy does not permit upstream %q to perform %s on this computer; nothing was done.", up.Name, safeName(req.Action))
	}
	ctx, cancel := context.WithTimeout(ctx, a.decideTimeout)
	defer cancel()
	v := spec.check(ctx, a, up, req)
	if !v.Allowed() && v.Code == "" {
		// A check that returned no verdict has not approved anything.
		return deny(codeInternal, "Prexy could not decide on %s; nothing was done.", safeName(req.Action))
	}
	// Checked after every lookup: a decision that ran out of time is never
	// an allow. A lookup that the time cut short may have answered with an
	// error that reads like an upstream being offline, or not at all.
	if v.Allowed() && outOfTime(ctx) {
		return deny(codeInternal, "Prexy ran out of time deciding on %s; nothing was done.", safeName(req.Action))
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
		return deny(codeBadRequest, "Prexy: invalid arguments for session.select: %v; nothing was done.", err)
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
	if scope := a.scopeSession(ctx, up, req, sid, wid); !scope.Allowed() {
		return scope
	}
	args := map[string]string{"session_id": sid}
	if wid != "" {
		args["window_id"] = wid
	}
	return allow(args)
}

// scopeSession checks that sessionID (and windowID and the envelope, if set)
// belong to upstream up, as it reports them now. It allows without
// arguments, which are the caller's to set.
//
// The session must be in the list upstream up gives now, within ownTimeout.
// That list is the upstream's own word: an upstream that lists the ID of
// another upstream's session passes. Session IDs are not guessable, and
// Prexy does not ask the other upstreams whether one is theirs.
func (a *Authorizer) scopeSession(ctx context.Context, up *config.Upstream, req ActionRequest, sessionID, windowID string) Verdict {
	if req.SessionID != "" && checkID(req.SessionID, "session") != nil ||
		req.BlockID != "" && checkID(req.BlockID, "block") != nil {
		return deny(codeBadRequest, "Prexy: the request names a malformed session or block; nothing was done.")
	}
	if req.BlockID != "" && req.SessionID == "" {
		return deny(codeBadRequest, "Prexy: the request names a block without its session; nothing was done.")
	}
	if !a.mayAsk(up.Name) {
		return deny(codeRefused, "Prexy: upstream %q asked for too many actions in a short time. Try again in a moment; nothing was done.", up.Name)
	}
	octx, cancel := context.WithTimeout(ctx, a.ownTimeout)
	own, err := a.listSessions(octx, up.Name)
	cancel()
	if err != nil {
		return deny(codeInternal, "Prexy could not list the sessions of upstream %q; nothing was done.", up.Name)
	}
	for _, sid := range []string{sessionID, req.SessionID} {
		if sid != "" && !contains(own, sid) {
			return deny(codeRefused, "Prexy: that session is not a session of upstream %q; nothing was done.", up.Name)
		}
	}
	if windowID != "" {
		wins, err := a.inspect.Windows(ctx, up.Name, sessionID)
		if err != nil {
			return deny(codeInternal, "Prexy could not read the session's windows; nothing was done.")
		}
		if !contains(wins, windowID) {
			return deny(codeNotFound, "Prexy: that window does not exist in the session; nothing was done.")
		}
	}
	if req.BlockID != "" {
		blocks, err := a.inspect.Blocks(ctx, up.Name, req.SessionID)
		if err != nil {
			return deny(codeInternal, "Prexy could not read the session's blocks; nothing was done.")
		}
		if !contains(blocks, req.BlockID) {
			return deny(codeRefused, "Prexy: that block is not in a session of upstream %q; nothing was done.", up.Name)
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

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
