package proxy

import (
	"bytes"
	"context"
	"encoding/json"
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
	codeInternal   = "internal"
)

// Verdict is the outcome of an authorization check. A zero Verdict allows.
type Verdict struct {
	Code    string
	Message string
}

// Allowed reports whether the verdict permits the action.
func (v Verdict) Allowed() bool { return v.Code == "" }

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

	mu    sync.Mutex
	known map[string]map[string]bool // upstream name -> session IDs last seen there
}

// NewAuthorizer builds an Authorizer over all configured upstreams.
func NewAuthorizer(ups []*config.Upstream, inspect Inspector) *Authorizer {
	return &Authorizer{upstreams: ups, inspect: inspect, peerTimeout: 2 * time.Second, known: map[string]map[string]bool{}}
}

// Decide authorizes one action request from upstream up.
func (a *Authorizer) Decide(ctx context.Context, up *config.Upstream, req ActionRequest) Verdict {
	spec, ok := actions[req.Action]
	if !ok || !up.Allows(spec.permission) {
		return Verdict{codeRefused, fmt.Sprintf("prexy does not permit host %q to perform %s on this computer; nothing was done.", up.Name, safeName(req.Action))}
	}
	return spec.check(ctx, a, up, req)
}

func safeName(s string) string {
	if len(s) > 64 {
		s = s[:64] + "…"
	}
	return fmt.Sprintf("%q", s)
}

// strictObject decodes args as a JSON object whose keys are all in allowed.
// null and a missing value count as an empty object.
func strictObject(args json.RawMessage, allowed ...string) (map[string]json.RawMessage, error) {
	obj := map[string]json.RawMessage{}
	t := bytes.TrimSpace(args)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return obj, nil
	}
	if t[0] != '{' {
		return nil, fmt.Errorf("arguments must be an object")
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
	obj, err := strictObject(req.Args, "session_id", "window_id")
	if err == nil {
		var sid, wid string
		if sid, err = idArg(obj, "session_id", "session", true); err == nil {
			if wid, err = idArg(obj, "window_id", "window", false); err == nil {
				return a.scopeSession(ctx, up, req, sid, wid)
			}
		}
	}
	return Verdict{codeBadRequest, fmt.Sprintf("prexy: invalid arguments for session.select: %v; nothing was done.", err)}
}

// scopeSession checks that sessionID (and windowID and the envelope, if set)
// belong to upstream up and to no other upstream prexy knows.
func (a *Authorizer) scopeSession(ctx context.Context, up *config.Upstream, req ActionRequest, sessionID, windowID string) Verdict {
	if req.SessionID != "" && checkID(req.SessionID, "session") != nil ||
		req.BlockID != "" && checkID(req.BlockID, "block") != nil {
		return Verdict{codeBadRequest, "prexy: the request names a malformed session or block; nothing was done."}
	}
	if req.BlockID != "" && req.SessionID == "" {
		return Verdict{codeBadRequest, "prexy: the request names a block without its session; nothing was done."}
	}
	own, err := a.inspect.Sessions(ctx, up.Name)
	if err != nil {
		return Verdict{codeInternal, fmt.Sprintf("prexy could not list the sessions of host %q; nothing was done.", up.Name)}
	}
	a.remember(up.Name, own)
	others := a.otherSessions(ctx, up.Name)

	for _, sid := range []string{sessionID, req.SessionID} {
		if sid == "" {
			continue
		}
		if !contains(own, sid) || others[sid] {
			return Verdict{codeRefused, fmt.Sprintf("prexy: that session is not a session of host %q; nothing was done.", up.Name)}
		}
	}
	if windowID != "" {
		wins, err := a.inspect.Windows(ctx, up.Name, sessionID)
		if err != nil {
			return Verdict{codeInternal, "prexy could not read the session's windows; nothing was done."}
		}
		if !contains(wins, windowID) {
			return Verdict{codeNotFound, "prexy: that window does not exist in the session; nothing was done."}
		}
	}
	if req.BlockID != "" {
		blocks, err := a.inspect.Blocks(ctx, up.Name, req.SessionID)
		if err != nil {
			return Verdict{codeInternal, "prexy could not read the session's blocks; nothing was done."}
		}
		if !contains(blocks, req.BlockID) {
			return Verdict{codeRefused, fmt.Sprintf("prexy: that block is not in a session of host %q; nothing was done.", up.Name)}
		}
	}
	return Verdict{}
}

// otherSessions returns the session IDs every other upstream reports now, or
// reported when last reachable.
func (a *Authorizer) otherSessions(ctx context.Context, self string) map[string]bool {
	var wg sync.WaitGroup
	for _, u := range a.upstreams {
		if u.Name == self {
			continue
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, a.peerTimeout)
			defer cancel()
			if ids, err := a.inspect.Sessions(cctx, name); err == nil {
				a.remember(name, ids)
			}
		}(u.Name)
	}
	wg.Wait()
	out := map[string]bool{}
	a.mu.Lock()
	defer a.mu.Unlock()
	for name, set := range a.known {
		if name == self {
			continue
		}
		for id := range set {
			out[id] = true
		}
	}
	return out
}

// remember records session IDs seen on an upstream. IDs are never reused, so
// earlier ones are kept as well.
func (a *Authorizer) remember(upstream string, ids []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.known[upstream]
	if set == nil {
		set = map[string]bool{}
		a.known[upstream] = set
	}
	for _, id := range ids {
		set[id] = true
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
