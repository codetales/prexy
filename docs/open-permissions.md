# Rex open permissions

Prexy uses each upstream's `permissions.open` policy to decide which
URLs that upstream can open in Rex.app. The policy is default-deny
and applies to both direct and queued `client.url.open` actions.

## Example configuration

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
local_forwards = [3000, 5173]

[upstream.permissions]
"session.select" = true

[upstream.permissions.open]
localhost = { http = [3000, 5173] }
file = false

[upstream.permissions.open.https]
allow = [
  { origin = "github.com", paths = ["/login/device", "/login/oauth/authorize"] },
  { origin = "docs.example.com" },
  { origin = "builds.example.com:8443" },
]

[[upstream]]
name = "Workstation"
listen = "~/.prexy/workstation.sock"
ssh = { host = "workstation" }

[upstream.permissions.open]
http = true
file = true

[upstream.permissions.open.https]
allow = true
deny = [
  { origin = "admin.example.com" },
  { origin = "builds.example.com:8443" },
  { origin = "docs.example.com", paths = ["/admin"] },
]
```

Each `[[upstream]]` has its own permissions. Use either the table form
shown above or a string array such as
`permissions = ["session.select", "ssh-agent"]`. In a table, set
`"session.select"` and `"ssh-agent"` to booleans. Set `ssh_agent_socket`
directly under its upstream.

## HTTP and HTTPS

Configure `http` and `https` independently. A protocol entry can be a boolean or a table.

| Setting | Meaning |
| --- | --- |
| Protocol omitted or set to `false` | Deny ordinary web opens for the protocol. |
| Protocol set to `true` | Shorthand for `{ allow = true }`. |
| `allow = true` | Shorthand for `allow = [{ origin = "*" }]`. |
| `allow` omitted, `false`, or an empty list | Grant no ordinary web opens for the protocol. A table containing only `deny` therefore denies every ordinary web open for the protocol. |
| `allow` or `deny` as a list | Match any selector in that list. A request needs an allow match. A deny match always wins. |

An `allow` or `deny` selector has a required `origin` and an optional `paths` list.

- `origin` is the exact hostname and optional port. The enclosing table supplies the scheme. For example, `origin = "docs.example.com"` under `https` matches `https://docs.example.com:443`. Use the scheme's default port when either the selector or the request omits it. Match hostnames case-insensitively. Subdomains and nondefault ports need their own selectors.
- The literal `*` matches every ordinary web origin under that scheme. It includes private-network destinations. The only wildcard syntax is a complete `origin = "*"`.
- Omit `paths` to match every path at the origin. A supplied list matches exact URL paths, with an empty list matching no paths. An empty URL path is equivalent to `/`. Query strings and fragments do not affect matching and pass through when the URL is opened.
- Match the initial URL. Browser redirects and DNS resolution may take the browser to services outside the matching rule.
- Use ASCII hostnames (Punycode for internationalized domains) and percent-escape characters that require it in URL paths.

Prexy checks and delivers URLs with the same interpretation of the
scheme, authority, and path. It rejects ambiguous forms such as web
URLs with user information, legacy numeric IPv4 spellings, and dot
segments in web paths. Unknown policy keys and malformed selectors
cause a configuration error. Omitted grants and unmatched valid
requests are policy refusals.

## Localhost

`permissions.open.localhost` is a sibling of `http`, `https`, and `file`. Each key under `localhost` is a web scheme, and its value is a list of remote TCP ports from 1 through 65535. An omitted scheme or an empty list grants no ports.

1. Route literal loopback destinations through this policy before evaluating web rules. Recognize localhost names and loopback IP addresses, including IPv4 and IPv6. Handle equivalent URL spellings consistently.
2. Match the request scheme and remote port against `localhost`. Apply the scheme's default port if the URL omits it.
3. Require an existing Mac-side forward to the remote loopback service on that configured upstream and port. Take the Mac-side destination from a forward mapping supplied by trusted local code.
4. Open the locally forwarded URL using the Mac-side address and port from the mapping, and preserve the requested path, query, and fragment. Refuse the request if there is no matching forward.

For example, Devbox's request for `http://localhost:5173/dashboard` could open `http://127.0.0.1:49152/dashboard` on the Mac if an existing forward maps Mac port 49152 to Devbox port 5173. A broad `http` rule grants neither a forward nor access to the Mac's own loopback service through a literal localhost URL.

Run Prexy on the same Mac as Rex.app. Set `local_forwards` directly
under the upstream to a list of distinct remote TCP ports from 1 through
65535. Prexy runs `rex forward open --url-only` through the upstream's
Prexy listener for each listed port. Install `rex` on Prexy's `PATH` and
give the upstream a default Rex session for the tunnel. Each forward
binds to an available port on `127.0.0.1` and logs `local forward ready`
with the bound address. Prexy drops the mapping when the forwarder
exits or Prexy stops. An open request requires both a `localhost` grant
and a live forward. Reverse tunnels remain subject to the existing
tunnel policy. [Current tunnel policy](how-it-works.md#what-happens-to-each-kind-of-traffic)

Validate these opens with Rex.app on macOS before release.
[Manual checklist](manual-checklist.md#rex-open-permissions)

## Files and other schemes

`file` is a boolean. Omission or `false` denies `file:` URLs. `true` allows the upstream to request well-formed `file:` opens using Rex.app's normal handling.

The boolean is the complete file policy for this version. A matching request reaches Rex.app for normal handling. Rex.app owns file lookup, download, and opening, so the grant trusts that behavior. Other schemes, including `mailto:` and custom app schemes, are denied.

## Implementation and acceptance

The config loader normalizes both permissions forms and all web
shorthands. The authorizer checks exactly one string argument named
`url` and rebuilds the arguments delivered to Rex.app. It uses the
upstream attached to the Prexy listener for every decision. A refused
direct request receives a Prexy error reply. A refused queued action
is removed. Prexy's action logs record the outcome without the URL.
[Config loader](../internal/config/config.go) · [URL action check](../internal/proxy/open.go) · [Authorization invariants](security.md#authorization-invariants)

The table describes the expected config and relay behavior. Use the real
Rex.app checks for app behavior, including how it opens the forwarded URL.
[Contribution guide](../CONTRIBUTING.md#changing-what-prexy-lets-through) · [Manual checklist](manual-checklist.md#rex-open-permissions)

| Case | Expected result |
| --- | --- |
| Legacy permission array, or nested existing grants | Existing grants retain their behavior. Neither form grants opens without an open policy. |
| Devbox requests either listed GitHub path with a query string | Allowed. The query string reaches the client. |
| Devbox requests a different GitHub path, subdomain, port, or equivalent HTTP URL | Refused. |
| Workstation requests an ordinary HTTPS URL outside its deny list | Allowed, with the same behavior as an explicit wildcard allow rule. |
| Workstation requests `https://admin.example.com/` or `https://docs.example.com/admin` | Refused. Deny wins over the wildcard. |
| A scheme has a deny list with no allow rule | Every ordinary web open for that scheme is refused. |
| A localhost request has a listed port and a verified forward for the requesting upstream | The client receives the Mac-side forwarded URL. |
| A localhost request has no matching forward, has a forward belonging to a different upstream, or comes from a host with only a web wildcard | Refused. |
| Workstation requests a well-formed file URL, and Devbox requests the same action separately | Allowed for Workstation and refused for Devbox. |
| An unknown scheme, ambiguous URL, malformed argument, or extra argument arrives | Refused. |
| An allowed or refused action arrives through the queued action path | The same policy applies as for a direct request. |
