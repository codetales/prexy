# prexy

prexy is a small authorization proxy that sits between the native Rex client
(Rex.app) and Rex servers you don't trust, such as agent sandboxes and remote
dev boxes. Rex.app connects to prexy on a local Unix socket, and prexy
connects on to the real server.

A Rex server can ask the client it is connected to to act: open a URL, change
a setting, switch sessions. Rex.app's Remote Control switch allows that for
every server at once or for none. With prexy in between, each server gets only
what you grant it, and every server starts with nothing. Agents on the remote
side keep using `rex do`, `rex open` and the rest of Rex's tooling unmodified.
prexy decides what reaches your Mac.

**Status: early release.** This is a minimum viable version.

- The only client action you can grant a server is `session.select`, limited
  to that server's own sessions. The only other permission is `ssh-agent`,
  which forwards your SSH agent into a server's sessions.
- prexy pins Rex API revision 31. A newer Rex.app or server keeps working
  as long as it still speaks revision 31.
- macOS is the primary platform. Linux builds exist; the service commands
  (`setup`, `start`, `stop`, `status`) work only on macOS.
- Some behaviour has not yet been checked against the real Rex.app. See
  [docs/security.md](docs/security.md#not-yet-verified-against-rexapp).

## Install

**Homebrew** (macOS and Linux):

```sh
brew install codetales/tap/prexy
```

**Release archive.** Download the archive for your system from
[GitHub Releases](https://github.com/codetales/prexy/releases), check where it
was built, and put the binary on your `PATH`:

```sh
gh release download --repo codetales/prexy --pattern 'prexy_*_darwin_arm64.tar.gz'
gh attestation verify prexy_*_darwin_arm64.tar.gz --repo codetales/prexy
tar -xzf prexy_*_darwin_arm64.tar.gz prexy
```

Archives exist for `darwin` and `linux`, each for `arm64` and `amd64`.

**With Go** (1.27.5 or newer):

```sh
go install github.com/codetales/prexy/cmd/prexy@latest
```

**From source**, with the toolchain pinned by [mise](https://mise.jdx.dev):

```sh
mise install
mise run build          # bin/prexy for this machine
```

`prexy version` prints the version and, when the build recorded them, the
commit, its time and the Go version.

## Quick start

1. **Write the configuration** in `~/.config/prexy/config.toml`. One upstream
   is one untrusted Rex server:

   ```toml
   [[upstream]]
   name = "Boxy"
   listen = "~/.prexy/boxy.sock"
   command = ["sbx", "exec", "boxy", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
   permissions = ["session.select"]
   ```

   [Configuration](#configuration) describes every key.
2. **Start prexy** as a service. It checks the configuration and prints the
   endpoint of each listener:

   ```sh
   prexy setup
   ```

   On Linux, or to try it out, run `prexy run` in a terminal instead.
3. **Point Rex.app at the listener.** Add a host whose endpoint is the
   socket's absolute path, such as `/Users/me/.prexy/boxy.sock`. Remove any
   host entry that reaches the same server directly.
4. **Turn on Remote Control** in Rex.app (Settings → Server → Client Info).
   This switch is global: from then on prexy is the only thing standing
   between an untrusted server and your client. Reach every untrusted server
   through prexy, never directly.
5. **Work through [docs/manual-checklist.md](docs/manual-checklist.md)** once.

After `brew upgrade prexy`, run `prexy start` to restart the service with the
new version. Before `brew uninstall prexy`, run `prexy stop` and delete
`~/Library/LaunchAgents/local.prexy.plist`.

`rex -S HOST` quietly falls back to the local server if the address doesn't
answer, so check that prexy is running when something looks wrong.

## How it works

prexy pins the control protocol to Rex API revision 31. It lowers the client's
`hello` to 31, and the server translates every message to that revision.
Nothing from the server reaches Rex.app until the server has sent a valid
`welcome` at revision 31.

The client never receives a control message as the server wrote it. prexy
reads each one strictly and builds the message it sends: the envelope from
the fields it knows, and everything it bases a decision on from the values it
checked. Strictly means: a message with the same key twice in any object, at
any depth, or with a key that differs only in case from a field prexy reads,
is not accepted. prexy and Rex.app therefore can't understand one message in
two ways. Payloads prexy has no rule about, such as an allowed event or the
result of an ordinary request, pass as the server's JSON once the message
has passed that check.

| Path | What prexy does |
| --- | --- |
| `welcome` | Must be the server's first message, with protocol `rex.control.v1` and `api_revision` 31. Rebuilt from the revision-31 fields. `carriers` and `features` are removed, so the client can't open a direct QUIC connection that skips prexy, and so are fields prexy doesn't know. |
| `client_perform_requested` (`rex do`, `rex open`, `client.perform`) | Checked against the host's permissions. An allowed request is rebuilt with the arguments prexy checked. A refused one is answered with `client.reply` and never reaches Rex.app. |
| `client_actions` in `client.action` results (`rex.client.queue`) | Checked against the same permissions. The result is rebuilt with only the allowed entries. Only the first 16 entries are checked; the rest are removed. |
| `client_call_requested` (cross-server calls) | Always refused, and prexy removes `servers`/`server` from outgoing `client.action`. |
| Tunnel `connection_requested` (`rex forward -R`, ssh-agent forwarding) | Dropped, except for SSH agent tunnels on hosts with the `ssh-agent` permission. See [SSH agent forwarding](#ssh-agent-forwarding). |
| Unknown message, event, session-event or block-event types | Dropped and logged (fail closed). |
| Events on prexy's allow lists | Delivered with their payload unchanged, in a rebuilt envelope. Event `seq` is renumbered, so dropped events leave no gap. |
| Responses | Delivered only to a request the client is waiting on, and only once. Request ids get a prefix on the way to the server, so prexy's own replies can't collide with the client's ids. |
| `/api/control` | Passed on only as a WebSocket handshake that offers `rex.control.v1`. Any other request gets 426 or 400, and the server is not contacted. |
| `/api/data` (terminal and byte streams) | Relayed as raw bytes, unparsed. |
| `/api/help`, `/llms.txt` | Relayed without the server's headers, with a content type prexy sets. Every other path, `/llms.html` included, returns 404. |

Malformed traffic is handled so that nobody waits on it:

- A request to the client that prexy can't read unambiguously is refused with
  `client.reply` and the code `bad_request`.
- A response prexy can't read is replaced by an error response of prexy's own
  (`internal`, status 502).
- Any other unreadable message is dropped.
- A missing, malformed or repeated `welcome`, an event `seq` that doesn't
  rise, or a request id the client reuses while it is still waiting closes
  the connection with status 1002. A `welcome` at another revision closes it
  with 1008, and so does a client `hello` that needs a revision newer than
  31.

### Refusals

Refusals use the error codes of Rex's `client.reply`:

- `refused` for actions the host isn't permitted, for sessions that aren't
  the host's, when prexy can't tell whose a session is, and when the host
  asks for more actions than prexy decides on in a short time.
- `bad_request` for malformed arguments to a permitted action.
- `not_found` for a window outside the session.
- `internal` when prexy could not ask the host itself for its sessions,
  windows or blocks, or ran out of time deciding.

Every message ends with "nothing was done." Refusals are logged with the
host, action, requester and reason. The log lines a host can cause are
limited, see [Limits](#limits); a line that follows a gap says how many were
left out (`lines_left_out=N`).

A request that prexy refuses at its HTTP edge, before there is a control
connection, is logged as `refused a request` with the status and the reason:
a `Host` that isn't loopback or a browser header on a TCP listener (403), a
path prexy doesn't relay (404), a method other than GET or HEAD (405), or a
request to `/api/control` that isn't a control handshake (426 or 400).

### What `session.select` requires

Session IDs don't say which server they belong to, so before allowing
`session.select` prexy checks the request over short connections of its own:

- The arguments are `session_id` and, optionally, `window_id`, and nothing
  else.
- The session must be in the requesting server's `session.list` now.
- No other configured upstream may list the same session ID, now or within
  the hour after it first stopped listing it.
- prexy must know every other upstream's sessions well enough to say so. If
  it doesn't, it refuses, and the message names the host in the way.
- A `window_id` must be one of the session's windows.
- The envelope's `session_id` and `block_id` must belong to that server too.

How well prexy knows another upstream's sessions is one of four states:

| State | Meaning | Decision |
| --- | --- | --- |
| live | The upstream listed its sessions for this decision. | Used. |
| cached | It can't be reached now, and listed its sessions earlier. | Used if the list is at most 2 minutes old. Refused if older. |
| unknown | It can't be reached and hasn't listed its sessions since prexy started. | Refused. |
| invalid | It was reached, but gave no usable list: malformed, more than 1024 sessions, or no answer in time. Or it was not reached, and the decision had less than 2 seconds left for it. | Always refused. |

A decision has 5 seconds, and the servers share them by rule. The requesting
server has 2 seconds to list its sessions. Every other upstream then has 2
seconds of its own, and they are asked at the same time. What is left,
about a second, is for the session's windows and blocks. So a requester that
stalls can't use up the time prexy needs to ask the others: an upstream
counts as unreachable only if it had its full 2 seconds. A decision that is
not made within the 5 seconds is refused, whatever prexy had found by then.

A host gets 32 decisions at once and one more every second. Past that prexy
refuses without asking any server. Every decision that is made asks every
upstream anew; nothing is cached to save queries.

The cost is availability. prexy asks an upstream for its sessions only when a
decision needs them. So while one configured upstream can't be reached,
`session.select` is refused on every other host, except within 2 minutes of
that upstream's last listing. An upstream that has not answered since prexy
started blocks the others until it answers once.

For a host that is often off, set `may_be_offline = true` on it. While it
can't be reached, prexy then goes by its last list at any age, or by nothing
if there is none. The price: sessions that host created since its last
listing are unknown to prexy. `may_be_offline` never excuses the invalid
state.

Each decision's log line says how each other upstream was checked, such as
`peers="Devbox=live Lab=cached(41s)"`.

See [docs/security.md](docs/security.md) for what prexy does and doesn't
protect against.

## Configuration

`~/.config/prexy/config.toml` (under `$XDG_CONFIG_HOME` if that is set), or
`--config PATH`. The file is a list of `[[upstream]]` tables, at least one.
Unknown keys are an error.

| Key | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Identifies the upstream in logs and refusal messages. Unique. |
| `listen` | yes | Where Rex.app connects: a Unix socket path or a loopback address with a fixed port. Unique. See [Listeners](#listeners). |
| `command` | one of the two | A program and its arguments whose stdin and stdout carry one connection to the server. See [Command upstreams](#command-upstreams). |
| `endpoint` | one of the two | The server's address: `http://host:port`, `https://host:port` or `unix:///path`. |
| `permissions` | no | What the upstream may do: `"session.select"`, `"ssh-agent"`. Empty or missing denies everything. |
| `ssh_agent_socket` | no | The agent to forward with `ssh-agent`: an absolute path, or one starting with `~/`. Default: prexy's own `SSH_AUTH_SOCK`. Needs the `ssh-agent` permission. |
| `may_be_offline` | no | `true` lets the other upstreams' `session.select` proceed while this one can't be reached. Default `false`. See [What `session.select` requires](#what-sessionselect-requires). |

```toml
# Preferred: a command whose stdin and stdout carry the connection. The Rex
# server then needs no network listener at all, only its Unix socket.
[[upstream]]
name = "Boxy"                          # shown in logs and refusals
listen = "~/.prexy/boxy.sock"          # a Unix socket: only your user can connect
command = ["sbx", "exec", "boxy", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
permissions = ["session.select"]       # empty or missing: deny everything

[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
command = ["ssh", "-o", "BatchMode=yes", "devbox", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
permissions = ["session.select"]
may_be_offline = true                  # a laptop-hours box: don't block Boxy while it is off

# Or an address: http://host:port, https://host:port or unix:///path.
[[upstream]]
name = "Lab"
listen = "~/.prexy/lab.sock"
endpoint = "http://lab.local:7297"
```

prexy reads the configuration once, at start. After a change, run
`prexy start` to restart the service.

### Listeners

`listen` is where Rex.app connects. It takes one of two forms:

- **A Unix socket path** (`~/.prexy/boxy.sock`, `/abs/path` or
  `unix:///abs/path`). Rex.app takes the socket's absolute path as the host
  endpoint. prexy creates the directory as `0700` if it is missing and the
  socket as `0600`, so only your user can connect. Prefer this: no port is
  open at all.
  - If the directory exists and other users can write to it, prexy warns at
    startup: they could put a socket of their own in its place.
  - The path can be at most 103 bytes long.
  - A socket left behind by a crash is replaced.
  - A socket that still answers means another prexy is running, and prexy
    stops with an error.
  - The socket is removed when prexy exits. Rex.app checks that the path
    exists when you add the host, so start prexy first.
- **A loopback address** (`127.0.0.1:47311`, `[::1]:47311` or
  `localhost:47311`). Rex.app takes `http://127.0.0.1:47311` as the endpoint.
  A TCP listener needs more trust than a socket: **every local user and
  process can connect to it** and reach that server through prexy as you do.
  prexy logs a warning for each TCP listener when it starts. Use one only on
  a machine where you trust everything that runs. Against web pages, prexy
  refuses on a TCP listener:
  - a request whose `Host` header is not a loopback address (DNS rebinding),
    with 403;
  - a request that carries `Origin` or any `Sec-Fetch-*` header, which only
    browsers send, with 403, on every path and before the server is
    contacted.

On both kinds of listener prexy serves only `GET` and `HEAD`, removes cookies
in both directions, relays none of the server's response headers, never
relays a redirect (the request fails with 502), and marks every HTTP response
as inert for a browser (`X-Content-Type-Options: nosniff`, a sandboxing
`Content-Security-Policy`, `Cross-Origin-Resource-Policy: same-origin`,
`Cache-Control: no-store`). The protocol switch that starts a data stream
carries only the WebSocket handshake headers.

### Command upstreams

- **No shell:** prexy runs `command` directly, with no shell, once for every
  connection. That means Rex.app's control connection, one data connection per
  visible pane, and prexy's own short checks. Closing a connection ends the
  command's whole process group. If the command fails, Rex.app gets an HTTP 502
  and prexy logs the command's stderr.
- **Socket access:** `socat` (or any program that joins stdin and stdout to the
  socket) must run as the user who owns the Rex socket. The socket is mode
  `0600`.
- **Connection cost:** every new connection pays the command's start-up time,
  so every terminal Rex.app opens pays it too. To see what one connection
  costs, time a no-op: `time sbx exec boxy true` or `time ssh devbox true`.
  For `ssh`, set up connection sharing as described in
  [docs/ssh-hosts.md](docs/ssh-hosts.md).
- **Close the old door:** once a server is reached through a command, start
  its Rex server without `--extra-listen …` and `--allow-anonymous`, and stop
  publishing its port. Otherwise anything that can reach that port bypasses
  prexy, and gets full access.

### SSH hosts

Reach a host over SSH with a `command` upstream. Don't add it to Rex.app as
`ssh://…`: Rex.app would then connect directly, past prexy.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
command = ["ssh", "-o", "BatchMode=yes", "devbox", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
permissions = ["session.select"]
```

prexy runs without a terminal, so `ssh` must log in without prompting, and
every terminal Rex.app opens is one more `ssh`, so turn on connection sharing
(`ControlMaster`). [docs/ssh-hosts.md](docs/ssh-hosts.md) walks through the
setup and what to check when new terminals open slowly.

### SSH agent forwarding

The `"ssh-agent"` permission forwards your SSH agent into **every session**
of that host, including new ones, for as long as prexy runs. `git push` and
`ssh` in those terminals can then use your keys. Hosts without the
permission never see your agent.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
command = ["ssh", "-o", "BatchMode=yes", "devbox", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
permissions = ["session.select", "ssh-agent"]
# ssh_agent_socket = "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"   # default: SSH_AUTH_SOCK
```

**How it works.** For each session, prexy runs Rex's own
`rex forward ssh-agent -s <session>` through its own listener, and restarts it
if it exits. It needs the `rex` CLI on the `PATH` that `prexy setup`
recorded; without it prexy logs an error and forwards nothing. Rex points
`SSH_AUTH_SOCK` in each terminal of the session at the forward. Agent requests
come back to your Mac, where your agent signs; keys never leave the Mac.

**What prexy checks:**

- **Which forwards are allowed:** only SSH agent tunnels created through
  prexy, by the client that created them or took them over, on hosts with the
  permission. A client takes a tunnel over by claiming it by name with
  `session.own_block`, as `rex forward ssh-agent` does after a long
  connection drop; the server saying so is not enough. Other tunnels stay
  blocked: `rex forward -R`, tunnels created by the server, and requests
  sent to Rex.app. A block that was created as something else never counts
  as an agent tunnel.
- **Hosts without the permission:** `rex forward ssh-agent` fails at once
  with "prexy does not permit host … to use your SSH agent".
- **Your local agent path:** removed before it reaches the host.
- **Starting by hand:** you can still run `rex -S Devbox forward ssh-agent`
  yourself on a permitted host. Rex allows one forward per session and the
  newest wins, so a hand-started forward replaces prexy's until prexy restarts
  its own.

**Limits.** The host names its sessions, so prexy bounds what they make your
Mac run: at most 32 forwarders per host. Sessions beyond that wait for a
free slot. Hosts don't share slots, so the most prexy runs is 32 for each
host with the permission. A host with more than 1024 sessions gets no
automatic forwarding. [Limits](#limits) has the rest.

**Exposure.** This is `ssh -A`, made permanent. While prexy runs and the host
is reachable, any process running as the host's Rex account, or as root, can
have your agent sign: pushing or logging in as you. It can't copy your keys.
To limit that:

- Load keys with confirmation (`ssh-add -c` plus an askpass program, or an
  agent that asks, such as 1Password or Secretive).
- Or point `ssh_agent_socket` at a separate agent that holds only the keys
  this host needs.

## Running prexy

### As a macOS service (recommended)

```sh
prexy setup     # install the LaunchAgent and start it; again after moving the binary or config
prexy status    # running (pid …), and where the log is
prexy stop      # stop it until `prexy start` or the next login
prexy start     # start it again, or restart it
```

- **What `setup` installs:** `~/Library/LaunchAgents/local.prexy.plist`. It
  runs `prexy run --config <absolute path>` at login, logs to
  `~/Library/Logs/prexy.log`, and restarts prexy if it crashes or exits
  with an error, as it does when one of its listeners fails.
- **`--config`:** `setup` takes `--config PATH`, checks that the
  configuration is valid, and prints the endpoint to give Rex.app for each
  host.
- **PATH:** `setup` records your current `PATH` in the LaunchAgent, because
  launchd starts programs with a minimal one. That lets `command` upstreams
  find `sbx` or `ssh`. Run `prexy setup` again if those move.
- **Homebrew:** `setup` records the path that survives upgrades
  (`…/opt/prexy/bin/prexy`), so after `brew upgrade prexy` a `prexy start` is
  enough.
- **Uninstalling:** run `prexy stop`, then delete the plist.

### In the foreground

```sh
prexy run --config ~/.config/prexy/config.toml     # -v for debug logs
```

On Linux, run this under your init system.

### Stopping and restarting

When prexy stops, it drops every client and server connection without a
WebSocket close frame, and waits up to 5 seconds for them to end. The server
then keeps the client's state for a reconnect, and Rex.app sees a lost
connection, as it would if prexy had crashed.

## Limits

A hostile server decides how many messages, sessions and IDs prexy sees.
These bounds keep it from deciding how much memory, log space and how many
processes prexy uses. Reaching a limit never allows anything: the result is a
refusal, a drop or a closed connection.

| What | Limit | At the limit |
| --- | --- | --- |
| One control message, either direction | 4 MiB | The connection ends. |
| One message on a connection of prexy's own (its queries, the SSH agent session watch) | 1 MiB | The query fails, or the watch starts over. |
| Client requests waiting for the server's response, per connection | 1024 | prexy answers further requests itself with `conflict`, status 409. |
| prexy's own `client.reply` requests waiting for a response, per connection | 256 | The oldest is forgotten; its response is dropped. |
| Separate runs of dropped events remembered, per connection | 1024 | The older half is forgotten. The `seq` of a response that old may then be too low, never too high. |
| IDs in one answer to prexy's own queries (sessions, windows, blocks) | 1024 | The answer is refused whole. For sessions, the host counts as invalid: `session.select` is refused on it and on every other host. |
| Session IDs remembered per host | 4096 | IDs no longer listed are forgotten, and `session.select` is refused on the other hosts for the next hour. |
| How long a session ID is remembered after its host stops listing it | 1 hour | |
| Age of an unreachable host's last session list | 2 minutes | Older: `session.select` is refused on the other hosts, unless the host has `may_be_offline`. |
| Time for the requesting host to list its sessions | 2 seconds | The request is refused. |
| Time for another host to list its sessions | 2 seconds | Not connected in time: unreachable. Connected but no answer: invalid. Fewer than 2 seconds left of the authorization: invalid. |
| Time for one authorization, queries included | 5 seconds | The request is refused. |
| Authorizations that ask the hosts, per requesting host | 32 at once, then 1 per second | The request is refused, and no host is asked. |
| Queued actions checked in one `client.action` result | 16 | The rest are removed. |
| Log lines a host can cause about dropped or refused messages | 60 at once, then 1 per 10 seconds | Lines are left out and counted. Separate limits of the same size apply to lines about allowed actions, about SSH agent forwarders starting and exiting, and about HTTP requests that prexy refused or the host failed. |
| SSH agent forwarders | 32 per host | Further sessions wait; prexy retries every 5 seconds. |
| Time for the SSH agent session watch to connect and read the session list | 20 seconds | prexy tries again after a delay that grows from 2 seconds to a minute. |
| Sessions waiting for a forwarder, per host | 32 | The rest get no agent until prexy next reads the host's session list. |
| Forwarder process starts, per host | 32 at once, then 1 per second | Starts wait their turn. |
| SSH agent tunnels remembered per host | 256, and 4 clients per tunnel | The oldest is forgotten and its connection requests are dropped until its forwarder creates a new tunnel. |
| Other blocks created through prexy and remembered as not agent tunnels, per host | 1024 | The oldest is forgotten. |
| Blocks a connection claimed with `session.own_block`, remembered per connection | 64 | The oldest is forgotten; a tunnel among them can no longer be taken over on that connection. |
| Stopping | 5 seconds | prexy exits and logs that connections were still open. |

Two more behaviours follow from these:

- A session list or session event for SSH agent forwarding that is malformed,
  has an invalid or repeated ID, or lists more than 1024 sessions changes
  nothing. prexy drops that connection and reads the list again after a
  delay that grows from 2 seconds to a minute.
- A tunnel that prexy can't record fails the request that created it, so a
  client never takes a tunnel for created that prexy won't serve. The same
  goes for an answer that gives a new agent tunnel the ID of a block created
  as something else, or the other way round.
- A decision that runs out of time, or that the host has no decisions left
  for, is a refusal like any other. Neither is ever an allow.

## Roadmap

Possible future work, not promises:

- More permissions, each off until you grant it to a host: tab selection and
  pane focus, pane zoom and scrolling, sidebar visibility, notification
  muting, and opening validated `http`/`https` URLs.
- A typing or activity guard, so that an allowed `session.select` can't
  switch your view in the middle of a keystroke.
- Newer Rex API revisions, following
  [docs/protocol-upgrade.md](docs/protocol-upgrade.md).

Any new permission has to keep the
[authorization invariants](docs/security.md#authorization-invariants).

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) covers building, the tests and fuzz
targets, and releasing.

## Security

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes, not in a
public issue. [docs/security.md](docs/security.md) has the threat model, the
risks prexy accepts, and its known gaps.

## License

[MIT](LICENSE).
