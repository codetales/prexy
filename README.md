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

`~/.config/prexy/config.toml` (or `--config PATH`). Each upstream is reached
either at an `endpoint` or through a `command`.

```toml
# Preferred: a command whose stdin and stdout carry the connection. The Rex
# server then needs no network listener at all, only its Unix socket.
[[upstream]]
name = "Boxy"                          # shown in logs and refusals
listen = "~/.prexy/boxy.sock"          # a Unix socket, or a loopback address
command = ["sbx", "exec", "boxy", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
permissions = ["session.select"]       # empty or missing: deny everything

[[upstream]]
name = "Devbox"
listen = "127.0.0.1:47312"             # loopback TCP works too
command = ["ssh", "devbox", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]

# Or an address: http://host:port, https://host:port or unix:///path.
[[upstream]]
name = "Lab"
listen = "127.0.0.1:47313"
endpoint = "http://lab.local:7297"
```

### Listeners

`listen` is where Rex.app connects. It takes one of two forms:

- **A Unix socket path** (`~/.prexy/boxy.sock`, `/abs/path` or
  `unix:///abs/path`). Rex.app takes the socket's absolute path as the host
  endpoint. prexy creates the directory as `0700` and the socket as `0600`, so
  only your user can connect. Prefer this: no port is open at all.
  - A socket left behind by a crash is replaced.
  - A socket that still answers means another prexy is running, and prexy
    stops with an error.
  - The socket is removed when prexy exits. Rex.app checks that the path
    exists when you add the host, so start prexy first.
- **A loopback address** (`127.0.0.1:47311`). Any local process can connect.
  prexy refuses requests with a non-loopback `Host` header (DNS rebinding) and
  browser requests that carry an `Origin`.

### Command upstreams

- **No shell:** prexy runs `command` directly, with no shell, once for every
  connection. That means Rex.app's control connection, one data connection per
  visible pane, and prexy's own short checks. Closing a connection ends the
  command's whole process group. If the command fails, Rex.app gets an HTTP 502
  and prexy logs the command's stderr.
- **Socket access:** `socat` (or any program that joins stdin and stdout to the
  socket) must run as the user who owns the Rex socket. The socket is mode
  `0600`.
- **Connection cost:** every new connection pays the command's start-up time.
  For `ssh`, turn on connection sharing so only the first connection does a
  full handshake:

  ```
  # ~/.ssh/config
  Host devbox
      ControlMaster auto
      ControlPath ~/.ssh/cm-%C
      ControlPersist 10m
  ```

  To see what one connection costs, time a no-op: `time sbx exec boxy true`
  or `time ssh devbox true`.
- **Close the old door:** once a server is reached through a command, start
  its Rex server without `--extra-listen …` and `--allow-anonymous`, and stop
  publishing its port. Otherwise anything that can reach that port bypasses
  prexy, and gets full access.

## Run

### As a macOS service (recommended)

```sh
prexy setup     # install the LaunchAgent and start it; again after moving the binary or config
prexy status    # running (pid …), and where the log is
prexy stop      # stop it until `prexy start` or the next login
prexy start     # start it again
```

- **What `setup` installs:** `~/Library/LaunchAgents/local.prexy.plist`. It
  runs `prexy run --config <absolute path>` at login, logs to
  `~/Library/Logs/prexy.log`, and restarts prexy if it crashes.
- **`--config`:** `setup` takes `--config PATH`, checks that the
  configuration is valid, and prints the endpoint to give Rex.app for each
  host.
- **PATH:** `setup` records your current `PATH` in the LaunchAgent, because
  launchd starts programs with a minimal one. That lets `command` upstreams
  find `sbx` or `ssh`. Run `prexy setup` again if those move.
- **Uninstalling:** run `prexy stop`, then delete the plist.

### In the foreground

```sh
prexy run --config ~/.config/prexy/config.toml     # -v for debug logs
```

## Point Rex.app at prexy

1. Add a host for each upstream whose endpoint is prexy's listener: the
   socket's absolute path (e.g. `/Users/me/.prexy/boxy.sock`) or
   `http://127.0.0.1:47311`. `prexy setup` prints them. Remove any host entries that
   reach those servers directly.
2. Turn on Rex.app's Remote Control (Settings → Server → Client Info). This
   switch is global: from then on prexy is the only thing standing between an
   untrusted server and your client. Reach every untrusted server through
   prexy, never directly.
3. Work through [docs/manual-checklist.md](docs/manual-checklist.md) once.

Note that `rex -S HOST` quietly falls back to the local server if the address
doesn't answer, so check that prexy is running when something looks wrong.
