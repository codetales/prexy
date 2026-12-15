# prexy

prexy is a small authorization proxy that sits between the native Rex client
(Rex.app) and Rex servers you don't trust, such as agent sandboxes and remote
dev boxes. Rex.app connects to prexy on a loopback port, and prexy connects on
to the real server.

Everything passes through unchanged except the ways a server can make your
client act. Agents on the remote side keep using `rex do`, `rex open` and the
rest of Rex's tooling unmodified. prexy decides what reaches your Mac.

This is the MVP (Phase 1 of [docs/GOAL.md](docs/GOAL.md)). The only client
action a server can be allowed is `session.select`, restricted to that server's
own sessions, and every server starts with nothing allowed.

## How it works

prexy pins the control protocol to Rex API revision 31. It lowers the client's
`hello` to 31, and the server translates every message to that revision.

| Path | What prexy does |
| --- | --- |
| `client_perform_requested` (`rex do`, `rex open`, `client.perform`) | Checked against the host's permissions. Refused requests are answered with `client.reply` and never reach Rex.app. |
| `client_actions` in `client.action` results (`rex.client.queue`) | Checked against the same permissions. Entries that aren't allowed are removed. |
| `client_call_requested` (cross-server calls) | Always refused, and prexy removes `servers`/`server` from outgoing `client.action`. |
| Tunnel `connection_requested` (`rex forward -R`, ssh-agent forwarding) | Dropped. |
| `carriers` and `features` in the welcome | Removed, so the client can't open a direct QUIC connection that skips prexy. |
| Unknown message, event or block-event types | Dropped and logged (fail closed). |
| Everything else on `/api/control` | Passed through. Request ids get a prefix and event `seq` is renumbered, so dropped events leave no gap and prexy's own replies can't collide with the client's ids. |
| `/api/data` (terminal and byte streams) | Relayed as raw bytes, unparsed. |
| `/api/help`, `/llms.txt`, `/llms.html` | Proxied. Every other path returns 404. |

Refusals use the codes Rex.app uses when Remote Control is off:

- `refused` for actions the host isn't permitted, and for sessions that aren't the host's.
- `bad_request` for malformed arguments to a permitted action.
- `not_found` for a window outside the session.

Every message ends with "nothing was done." Each refusal is logged with the
host, action, requester and reason.

Before allowing `session.select`, prexy checks the request over a short
connection of its own:

- The session must be in the requesting server's `session.list`.
- No other configured upstream may report the same session ID, now or earlier.
- A `window_id` must be one of the session's windows.
- The envelope's `session_id` and `block_id` must belong to that server too.

See [docs/threat-review.md](docs/threat-review.md) for what prexy does and
doesn't protect against.

## Build

The toolchain is pinned with [mise](https://mise.jdx.dev):

```sh
mise install
mise run build          # bin/prexy for this machine
mise run build-macos    # bin/prexy-darwin-arm64
mise run test           # unit + integration tests (integration needs the rex binary)
```

The integration tests start isolated Rex servers from `rex` on `PATH`, or from
`PREXY_TEST_REX`. They are skipped if Rex isn't installed.

## Configure

`~/.config/prexy/config.toml` (or `--config PATH`):

```toml
[[upstream]]
name = "sandbox"                       # shown in logs and refusals
listen = "127.0.0.1:7301"              # loopback only
endpoint = "http://sandbox.local:7297" # http://, https:// or unix:///path
permissions = ["session.select"]       # empty or missing: deny everything

[[upstream]]
name = "devbox"
listen = "127.0.0.1:7302"
endpoint = "unix:///Users/me/.ssh/devbox-rex.sock"   # e.g. the local end of ssh -L
```

prexy does not start SSH or Tailscale itself. To reach a server over SSH,
forward its socket or port yourself (for example
`ssh -L ~/.ssh/devbox-rex.sock:/run/user/1000/rex/server.sock devbox`) and point
`endpoint` at the local end.

Run it:

```sh
prexy --config ~/.config/prexy/config.toml     # -v for debug logs
```

## Point Rex.app at prexy

1. Add a host for each upstream whose endpoint is prexy's listener, for example
   `rex hosts add sandbox http://127.0.0.1:7301`. Remove any host entries that
   reach those servers directly.
2. Turn on Rex.app's Remote Control (Settings → Server → Client Info). This
   switch is global: from then on prexy is the only thing standing between an
   untrusted server and your client. Reach every untrusted server through
   prexy, never directly.
3. Work through [docs/manual-checklist.md](docs/manual-checklist.md) once.

Note that `rex -S HOST` quietly falls back to the local server if the address
doesn't answer, so check that prexy is running when something looks wrong.
