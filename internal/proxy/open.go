package proxy

import (
	"context"
	"encoding/json"

	"github.com/codetales/prexy/internal/config"
	"github.com/codetales/prexy/internal/openurl"
)

func checkOpen(ctx context.Context, a *Authorizer, up *config.Upstream, req ActionRequest) Verdict {
	obj, err := strictObject(req.Args, "url")
	var raw string
	if err != nil || len(obj) != 1 || json.Unmarshal(obj["url"], &raw) != nil || raw == "" {
		return deny(codeBadRequest, "Prexy: client.url.open requires exactly one string argument named url; nothing was done.")
	}
	u, err := openurl.Parse(raw)
	if err != nil {
		if err == openurl.ErrScheme {
			return deny(codeRefused, "Prexy: this URL scheme is not permitted; nothing was done.")
		}
		return deny(codeBadRequest, "Prexy: the URL is malformed or ambiguous; nothing was done.")
	}
	p := up.Open
	loopback := u.Scheme != "file" && u.Origin.Loopback()
	switch {
	case u.Scheme == "file":
		if !p.File {
			return deny(codeRefused, "Prexy: upstream %q is not permitted to open file URLs; nothing was done.", up.Name)
		}
	case loopback:
		if !p.AllowsLocalhost(u.Scheme, u.Origin.Port) {
			return deny(codeRefused, "Prexy: upstream %q is not permitted to open that localhost port; nothing was done.", up.Name)
		}
	default:
		if !p.AllowsWeb(u.Scheme, u.Origin, u.Path()) {
			return deny(codeRefused, "Prexy: the URL does not match the open policy for upstream %q; nothing was done.", up.Name)
		}
	}

	if req.SessionID != "" || req.BlockID != "" {
		if scope := a.scopeSession(ctx, up, req, "", ""); !scope.Allowed() {
			return scope
		}
	} else if !a.takeDecision(up.Name) {
		return decisionLimit(up.Name)
	}

	deliver := u.String()
	if loopback {
		found, ok := a.forwards.Load(forwardKey{up, u.Origin.Port})
		fwd, _ := found.(liveForward)
		if !ok || outOfTime(fwd.ctx) {
			return deny(codeRefused, "Prexy: there is no active local forward for that port on upstream %q; nothing was done.", up.Name)
		}
		deliver = u.Forwarded(fwd.addr)
	}
	return allow(map[string]string{"url": deliver})
}
