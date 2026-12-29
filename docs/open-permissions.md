# Open permissions

`rex open` on a server asks Rex.app to open a URL or a file on your Mac.
Through Prexy, each such request is checked against the upstream's
`permissions.open` policy. Without a policy, or without a matching rule,
the request is refused. The same policy applies to opens that a server
queues in its answer to a key binding.

You rarely type `rex open` yourself. A Rex terminal sets `BROWSER` to
`rex-open` for the programs it starts, so a tool on the server that signs
in through the browser, such as `gh auth login`, calls it for you. Without
a rule for that tool's URL, its browser step is refused.

A policy has these parts, each optional and each off by default:

| Key | Controls |
| --- | --- |
| `https`, `http` | Which web URLs can be opened. See [Web URLs](#web-urls). |
| `localhost` | Which of the server's own loopback ports can be opened, through a forward. See [Localhost](#localhost). |
| `file` | Whether `rex open FILE` works. See [Files and other schemes](#files-and-other-schemes). |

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

With this configuration:

| Request | Result |
| --- | --- |
| Devbox opens `https://github.com/login/device?code=1` | Allowed. The query string reaches the browser. |
| Devbox opens another GitHub path, a GitHub subdomain, another port, or the same page over `http` | Refused. |
| Devbox opens `http://localhost:5173/dashboard` | Allowed while the forward for port 5173 is up. The browser gets the forward's address on your Mac. |
| Devbox opens `http://localhost:8080/` | Refused. The port isn't listed. |
| Devbox opens a file | Refused. |
| Workstation opens `https://example.org/` or a file | Allowed. |
| Workstation opens `https://admin.example.com/` or `https://docs.example.com/admin` | Refused. A deny rule wins over `allow = true`. |
| Workstation opens `http://localhost:3000/` | Refused. `http = true` doesn't cover localhost. |
| Either opens `mailto:someone@example.com` | Refused. |

## Trying a URL and a file

Start with the [quick start](../README.md#quick-start). In a Rex terminal
on `devbox`, try the page GitHub CLI uses for device sign-in. This lets
you check the browser step without starting a login.

```sh
rex open https://github.com/login/device
```

The quick start grants only `session.select`, so Prexy refuses the
request. On your Mac, replace the `permissions = ["session.select"]`
line in the Devbox entry with the following tables.

```toml
[upstream.permissions]
"session.select" = true

[upstream.permissions.open]
file = false

[upstream.permissions.open.https]
allow = [{ origin = "github.com", paths = ["/login/device"] }]
```

Run `prexy reload` on your Mac. Once Rex.app reconnects, run these
commands on `devbox` one at a time.

```sh
rex open https://github.com/login/device
rex open https://github.com/settings
report_dir=$(mktemp -d) && printf 'Report from devbox\n' > "$report_dir/report.txt"
rex open "$report_dir/report.txt"
```

The first URL opens in your Mac's browser. Prexy refuses the second
because the path differs. It also refuses the text file.

The `file` grant covers **all files** the server asks to open. To try
it with a trusted test server, change `file = false` to `file = true`
on your Mac and run `prexy reload`. Repeat the last command on `devbox`.
Your Mac's default text editor should open a copy containing
`Report from devbox`. Restore your previous permissions and reload
when you're done.

## Web URLs

Configure `http` and `https` separately. Each can be a boolean or a table
with `allow` and `deny`.

| Setting | Meaning |
| --- | --- |
| Omitted or `false` | No web opens for that scheme. |
| `true` | Every web URL of that scheme. Short for `{ allow = true }`. |
| `allow = true` | Every origin. Short for `allow = [{ origin = "*" }]`. |
| `allow = [ … ]` | URLs that match one of the listed rules. |
| `deny = [ … ]` | URLs that match one of the listed rules are refused, even if `allow` matches. |

A URL needs a match in `allow`. A table with only `deny` allows nothing.

Each rule in `allow` or `deny` has an `origin` and can have `paths`:

- **`origin`** is a hostname with an optional port, such as
  `docs.example.com` or `builds.example.com:8443`. Without a port it means
  the scheme's default port. Hostnames match exactly, ignoring case.
  A subdomain or another port needs its own rule.
- **`origin = "*"`** matches every origin of that scheme, including
  addresses on your private network. No other wildcard exists.
- **`paths`** lists exact URL paths. Without `paths`, the rule matches
  every path at the origin. An empty list matches none. A URL without a
  path counts as `/`.
- Query strings and fragments are not matched. They pass through to the
  browser.
- Write hostnames in ASCII, using Punycode for internationalized domains,
  and percent-escape path characters that need it.

Prexy refuses URLs that it and a browser could read differently: URLs with
a user name or password, numeric IPv4 spellings such as `0x7f.1`, paths
with `.` or `..` segments, `//` or an escaped slash, and URLs with
spaces, backslashes or non-ASCII characters.

Prexy checks only the URL that is opened. A page can redirect the browser
anywhere, and a hostname can resolve to any address. An `allow` rule
doesn't limit either.

## Localhost

A development server on the upstream listens on the upstream's loopback
address, which your Mac's browser can't reach. Prexy can forward such a
port to your Mac and rewrite the URL to match. Two settings are needed,
both for the same upstream:

```toml
[[upstream]]
# name, listen, and how to reach the server
local_forwards = [5173]

[upstream.permissions.open]
localhost = { http = [5173] }
```

Write `local_forwards` above the `[upstream.permissions]` header
([why](configuration.md#permissions)). Every port under `localhost` must
also be in `local_forwards`, or Prexy doesn't start.

- **`local_forwards`** lists the server's loopback ports to forward. For
  each, Prexy runs `rex forward open --url-only` through its own listener
  while it runs. The forward listens on a free port on `127.0.0.1` on
  the machine running Prexy, and Prexy logs `local forward ready` with
  that address.
- **`permissions.open.localhost`** lists, per scheme (`http` or `https`),
  the server ports that `rex open` may name.

When the server then opens `http://localhost:5173/dashboard`, Prexy
replaces the host and port with the forward's, for example
`http://127.0.0.1:49152/dashboard`, and keeps the path, query and
fragment. A URL without a port means the scheme's default port.

A localhost URL is one whose host is `localhost`, a name ending in
`.localhost`, `localhost.localdomain`, or a loopback IP address such as
`127.0.0.1` or `[::1]`. Such a URL is never matched against the `http`
and `https` rules, so `http = true` can't open a service on your Mac's
own loopback address.

Requirements and limits:

- Run Prexy on the same Mac as Rex.app, since the browser connects to
  the forward on `127.0.0.1`.
- Prexy needs the `rex` command on its `PATH`. Rex.app usually provides
  it. Check with `command -v rex` in the shell where you run
  `prexy setup`.
- The upstream needs a session. Rex keeps the forward in the upstream's
  default session.
- A request is refused while its forward is down. Prexy restarts a
  forwarder that exits, after a delay that grows from 2 seconds to a
  minute.
- Every local user and process on your Mac can connect to a forward, for
  as long as Prexy runs, whether or not a URL was opened. List only ports
  you would publish to your Mac.
- The browser sends `127.0.0.1` and the forward's port as the host. A
  server that checks the `Host` header, or an `https` server with a
  certificate for its own name, may not work through the forward.

Reverse forwards, which let a server reach into your Mac, stay
[blocked](how-it-works.md#what-happens-to-each-kind-of-traffic).

## Files and other schemes

`file = true` lets `rex open FILE` on the server work. Rex.app downloads
the file from the server and opens it in its default app on your Mac. The
setting is all or nothing: Prexy checks that the request is a well-formed
`file:` URL and leaves which file, and what opens it, to Rex.app. Grant it
only to a server whose files you would open.

Every other scheme is refused, including `mailto:` and custom app schemes.

## Refusals and logging

A refused `rex open` prints Prexy's reason, such as
`the URL does not match the open policy for upstream "Devbox"`. A refused
queued open is removed. Prexy logs each allowed and refused open without
the URL.

Since the log leaves the URL out, ask the tool for it when you need to
write a rule. Run the tool on the server with `BROWSER=echo`, for example
`BROWSER=echo gh auth login`, so that it prints the URL in place of
opening it. Many tools also print the URL themselves when the browser
step fails. The rule needs the URL's host, its port if it has one, and
its path. Leave out the query string.

Direct and queued opens share a per-upstream budget with `session.select`:
a burst of 32, replenished by one per second. See [Limits](limits.md).

A mistake in the policy is a configuration error, and Prexy doesn't
start. That covers an unknown key, a malformed origin, and a port under
`localhost` that is missing from `local_forwards`.

[How Prexy works](how-it-works.md) and the
[security model](security.md) describe the checks behind this.
