# Security model

This page says what Prexy protects against, what it lets through, and
what it leaves open. Start with
[Using Prexy for untrusted servers](#using-prexy-for-untrusted-servers)
and [Known gaps](#known-gaps).

Related pages: [Limits](limits.md) has every bound named here.
[Compatibility](compatibility.md) says what has been tested with Rex.app.
[Authorization invariants](invariants.md) is for code changes. To report
a vulnerability, see [SECURITY.md](../SECURITY.md).

## Using Prexy for untrusted servers

Remote Control is global in Rex.app, and Prexy's policy covers only the
connections that go through a Prexy listener. Before you enable Remote
Control:

- Remove Rex.app's direct host entries for untrusted servers, and
  disconnect from them. Reach each one through Prexy only.
- For an `ssh`, `sbx` or `docker` upstream, keep the Rex server on its
  Unix socket. Remove network listeners and published ports you don't
  need, so that no direct route exists.
- Use a Unix-socket [listener](configuration.md#listeners) in a directory
  only your user can write. A TCP listener lets every local process reach
  the server through Prexy.
- For SSH upstreams, set `ForwardAgent no`. OpenSSH's agent forwarding is
  separate from Prexy's `ssh-agent` permission.

Turn Remote Control off again before you connect directly to an untrusted
server.

## Threat model

The remote Rex server, and every process on it, is hostile. It can send any
message the protocol allows, with any IDs and arguments, in any order, and it
can forge events. It can also send messages the protocol doesn't allow:
malformed JSON, repeated keys, floods, or nothing at all.

Prexy runs on your Mac, which is trusted, and so is the Mac's own local Rex
server, which Prexy does not proxy. Other local users are not trusted with a
Unix-socket listener, which only your user can open. A TCP listener trusts
every local user and process.

The design rule: **Prexy blocks what Rex.app blocks when Remote Control is
off, and lets through what Rex.app lets through then.** On top of that, it is
stricter in three places:

- queued client actions,
- cross-server calls,
- tunnels.

Protocol facts come from the server's `/llms.txt` (Rex 1.0.1, API revision
31) and experiments against isolated servers.

## Handled by Prexy

In short:

- **Requests to act on your Mac** are refused unless the upstream has
  the permission, whether a server sends them directly or queues them
  behind a key binding. Allowed requests are rebuilt from the values
  Prexy checked.
- **Routes around Prexy** are closed: calls to other servers, reverse
  forwards, redirects, and a welcome that points Rex.app at another port.
- **Anything Prexy doesn't recognize** is dropped. That goes for unknown
  message and event types, answers nobody asked for, and JSON or URLs
  that Prexy and Rex.app could read differently.
- **A server can't tie Prexy up.** Decisions have time limits, and what
  Prexy stores, logs and runs for a server is bounded.
- **The listener is yours alone** on a Unix socket. On TCP, Prexy rejects
  requests that come from web pages.

The table has every mechanism, for readers who audit Prexy or know the
Rex protocol.

| Mechanism | Risk | Prexy |
| --- | --- | --- |
| `client_perform_requested`, from `client.perform`, `rex do` or `rex open` | Any process on the server can have Rex.app run any of its ~230 actions with any arguments, including settings and opening URLs or files. The envelope `session_id`/`block_id` is not checked by the server. | Default deny per upstream. `session.select` is scoped to the requesting server's sessions, windows and blocks. `client.url.open` requires a matching [open policy](open-permissions.md), and a localhost URL also requires a local forward for the requesting upstream. The client gets the request rebuilt from the checked values. |
| `client_actions` in a `client.action` result (`rex.client.queue`) | A key bound to a server Lua action returns arbitrary client actions to run. | Filtered with the same policy. The result is rebuilt with only the allowed entries. Entries past a fixed count are removed unchecked. |
| `client_call_requested` | A Lua action makes your client call any method on another server you're connected to. | Refused. `servers`/`server` are stripped from `client.action`, so the server never learns of other servers. |
| Tunnel `connection_requested` | Makes your client open local connections, for reverse forwards and ssh-agent forwarding. Block ownership can be steered to your client. | Dropped, except on upstreams with `ssh-agent`, for SSH agent tunnels the requesting client created through Prexy or took over, addressed to that client. Taking over needs the client's own `session.own_block` for that tunnel, not only the server's `block_owner_changed`. A block created through Prexy as something else is never an agent tunnel, whatever ID the server answers with. Reverse forwards stay blocked. |
| `carriers` in the welcome | Points the client at another port (QUIC) that bypasses Prexy. | The welcome is rebuilt from the revision-31 fields without `carriers` and `features`. Unknown fields are not copied. |
| Unknown message, event, session-event and block-event types | New client-execution mechanisms. | Dropped (fail closed). Prexy requires a valid welcome that declares API revision 31 and applies its revision-31 filters to subsequent messages. |
| Ambiguous JSON | The server passes `client.perform` arguments on byte for byte, so any process on it can send a key twice, or in another case. A client that reads the first key where Prexy read the last would act on a value Prexy never checked. | Every message from the server is read strictly: a repeated key at any depth, or a key that differs only in case from a field Prexy reads, makes the message unreadable. Unreadable requests are refused with `bad_request`, unreadable responses are replaced by a local error, the rest is dropped. |
| Ambiguous URLs | A URL that Prexy and the browser read differently would be checked as one destination and opened as another. | Prexy accepts only URL forms it reads the same way a browser does, and delivers the URL it checked. See [Web URLs](open-permissions.md#web-urls). |
| Cross-server confusion | Session IDs don't say which server they belong to, so server A could name server B's session. | The session must be in the requester's own list, fetched for the decision. A server that lists another server's session ID as its own is not caught: see [Known gaps](#known-gaps). |
| Stalling | A server could hold back its answers to Prexy's queries, or never finish closing Prexy's query connection, to hold a decision open. | Each decision has a time limit, and the requester a shorter one to list its sessions. A decision that is out of time is refused. Prexy never waits for a server to finish closing one of its own connections. |
| Unsolicited and repeated responses | A response the client isn't waiting for, or a second answer to one request, could be taken for the result of another. | A response is delivered only to a waiting request, once. A request id the client reuses while it waits closes the connection. |
| Sequence numbers | Dropped events would show as gaps, and a forged `seq` could make the client skip an event. | Prexy numbers the events it delivers itself. A server `seq` that doesn't rise closes the connection. A response's `seq` is translated, and is never too high. |
| Redirects | A redirect could point Prexy, or the client, at a destination the server chose, such as a service only reachable from your Mac. | Never followed on control connections, never relayed on the other paths (502). |
| Requests from web pages | A browser page could open a connection to `127.0.0.1`, and server-controlled content could run under Prexy's loopback origin. | On TCP listeners Prexy rejects non-loopback `Host` headers and requests with `Origin` or any of four `Sec-Fetch-*` headers before contacting the server. It serves only `/api/control`, `/api/data`, `/api/help`, and `/llms.txt`. Prexy checks the WebSocket handshake on `/api/control`, strips cookies in both directions, and sets content types and restrictive browser response headers. From the upstream response it keeps only `Content-Length` or the handshake headers for an `/api/data` upgrade. |
| Resource use | The server decides how many messages, sessions, IDs and tunnels Prexy sees, and so how much it stores, logs and runs. | Message sizes, tracked IDs, decisions, forwarder processes and log rates are all bounded. Reaching a bound refuses, drops or closes, and never allows. |
| Shutdown | A stopped Prexy that left relayed connections open would leave a path with nothing checking it. | Stopping drops every client and server connection, without a close frame. A listener that fails stops Prexy the same way, and Prexy exits with an error so that launchd starts it again. |
| Local socket | A Unix socket that is open to other users for a moment after it is created, or whose mode is changed through a link, lets another local user in. | The socket is created with mode 0600, under a file mode creation mask, and its mode is checked without following links. Prexy warns if other users can write to the socket's directory. |

## Traffic that still reaches Rex.app

Prexy passes the following traffic. What Rex.app does with it depends on
the app's version and settings. Each item says what was seen with
Rex.app 1.0.0; [Compatibility](compatibility.md#checked-with-rexapp) has
the full record.

1. **Key bindings from the server's `init.lua`.** `client.keymap` returns the
   server's merged bindings, which can bind any key to any client action with
   any arguments, such as `client.url.open{url=…}`,
   `client.setting.terminal.shell.command{value=…}` or `client.host.add`.
   - *With Rex.app 1.0.0:* not a risk. Rex.app takes its keymap from the
     Mac's own server and never ran a remote server's bindings.
   - *Possible fix later:* keep client-action bindings only if Rex.app itself
     sent them in `defaults`/`overrides`.
2. **Prompts (`client_prompt_requested`).** Any process on the server can ask
   for a `rex.ui` input or pick dialog on your Mac, for example by running a
   configured action via `rex do`. The answer goes back to the server. A
   client that shows such a dialog can be used for phishing ("re-enter your
   password").
   - *With Rex.app 1.0.0:* not a risk. Rex.app answered the prompt at once
     without showing it.
   - *Possible fix later:* forward prompts only while your own `client.action`
     is in flight.
3. **Terminal events.**
   - `url_clicked` and `selection_copied` can be faked by any process on the
     server sending mouse `block.event`s through the CLI. Your click isn't
     needed.
   - `clipboard_written` (OSC 52) and `desktop_notification` (OSC 9/777) come
     from program output.
   - *With Rex.app 1.0.0:* a remote program can write your clipboard
     through OSC 52. No notification appeared. Forged `url_clicked` events
     were not tried, and what Rex.app does with them depends on its
     "Links That Open Apps" setting.
   - *Possible fix later:* forward `url_clicked`/`selection_copied` only after
     your own mouse release on that block, and drop `clipboard_written`.
4. **Escape sequences in the terminal stream.** `/api/data` carries raw VT
   output that Rex.app renders with Ghostty: OSC 8 links, OSC 52 clipboard
   writes, OSC 9 notifications, title changes, and anything else the
   emulator acts on. Prexy does not parse the stream. Doing so would add
   latency and break data resume, which counts bytes exactly.
5. **Host lists (`hosts_changed`, `hosts.list`).** A server can declare hosts,
   including `ssh://-oProxyCommand=…` endpoints. Rex.app reads hosts from its
   home server (your Mac), so remote lists shouldn't be used.
6. **The contents of allowed events and ordinary results.** Prexy checks
   their type and that no key repeats, not their fields.

## SSH agent forwarding

[Configuration](configuration.md#ssh-agent-forwarding) says how to set the
`ssh-agent` permission up. This section says what it exposes and how Prexy
confines it.

- **Exposure is `ssh -A`'s, made permanent.** On an upstream with
  `ssh-agent`, Prexy forwards your agent into every session while it runs,
  using Rex's own `rex forward ssh-agent`. Any process running as the
  server's account, or as root, can have your agent sign for as long as
  your Mac is up and connected. It can't read your keys.
- **What limits the damage:**
  - Confirmation per use (`ssh-add -c`, 1Password, Secretive). The prompt
    can't say which server asked.
  - A separate agent with only the needed keys, set through
    `ssh_agent_socket`.
- **What the server learns:** it doesn't see your local agent path, because
  Prexy removes `client_target`.
- **What the server can make your Mac run:** one `rex` process per session
  it lists, up to a per-upstream cap and start rate. Upstreams don't share
  a pool, so one can't take another's. A session list that is malformed or
  too long changes nothing.
- **Which tunnels pass:** only SSH agent tunnels that Prexy saw its own
  forwarder create. Prexy remembers a bounded number per upstream. A
  tunnel it has forgotten, or couldn't record, gets no connections until
  its forwarder creates a new one.
- **Taking a tunnel over:** a forwarder that was disconnected for longer
  than the server keeps a client comes back as a new client and claims its
  tunnel with `session.own_block`. Prexy follows the owner change only for
  a tunnel the connection claimed by name.
- **Blocks that are not agent tunnels:** Prexy remembers recent blocks
  that `session.new_block` created as something else, such as a port
  forward. The server can't pass one of them off as a new agent tunnel to
  get its connection requests through.

## Opening URLs

[Open permissions](open-permissions.md) says how to write an `open`
policy. What it exposes:

- **An allowed URL opens without a click from you.** Any process on the
  server can open any URL the policy allows, at any time and any number
  of times.
- **Prexy checks the first URL only.** Redirects and DNS can take the
  browser elsewhere. `origin = "*"` includes addresses on your private
  network.
- **`file = true` trusts Rex.app's file handling.** Prexy checks the form
  of the `file:` URL, not which file it names or what opens it.
- **A local forward is open to your whole Mac.** Every local user and
  process can connect to a `local_forwards` port while Prexy runs.
- **Localhost URLs can't reach your Mac's own services.** A loopback URL
  is only ever rewritten to a forward of the requesting upstream, or
  refused.

## Known gaps

- **Direct connections bypass Prexy.** Its policy applies only to clients
  connected through a Prexy listener. Processes on the server that can
  access Rex can still use its socket. See
  [Using Prexy for untrusted servers](#using-prexy-for-untrusted-servers).
- **No typing guard.** An allowed `session.select` can switch your view while
  you're typing. Prexy only sees input sent to proxied servers, so a guard
  would be partial.
- **A server can list a session that isn't its own.** Prexy takes a
  server's session list as its word and does not ask the other servers. A
  server with `session.select` that learns the ID of a session on another
  server, proxied or not, can list it and ask to select it, and Prexy
  allows the request. The same holds for sessions on your Mac's local
  server. Prexy assumes the session ID is hard to discover without access
  to the other server. Whether Rex.app constrains selection to the
  requesting connection in this case is unverified. Asking only the
  requesting server lets selection work while other servers are offline.
- **An `ssh`, `sbx` or `docker` upstream names its own socket.** Prexy asks
  the `rex` on the server's machine for the socket and puts the answer
  into the command it runs for each connection. It accepts only an
  absolute path of letters, digits and `. _ + @ - /`, so the answer can't
  add an option, a second command or a `socat` address. Within that, the
  server chooses which socket on its own machine Prexy connects to. Set
  `socket` to choose it yourself.
- **An `ssh` upstream keeps one SSH connection open.** Prexy shares a
  connection per SSH host, with its control socket in `~/.prexy/ssh` (mode
  `0700`). It stays for 10 minutes after its last use, also after Prexy
  stops. Any process running as you can run commands on the SSH host over it
  without logging in again, as it can with your key or agent.
- **TCP listeners accept every local user and process.** Prexy warns about
  each one at startup. A browser that sends neither `Origin` nor a
  `Sec-Fetch-*` header can still load `/llms.txt` or `/api/help` from a TCP
  listener; it gets inert text or JSON. A local program can also use up the
  log budget for HTTP refusals, and so hide the line that says why Rex.app
  was refused. Unix-socket listeners have none of these problems.
- **Forwarder processes are capped per upstream, not in total.** Each
  upstream with `ssh-agent` or `local_forwards` can make Prexy run its
  share of `rex` processes, and for an `ssh`, `sbx`, `docker` or `command`
  upstream as many of its command. The total grows with the number of such
  upstreams you configure. An upstream with more sessions than the cap
  gets agent forwarding in only some of them.
- **An `ssh-agent` server decides which of its connections is a tunnel's
  client.** Client IDs come from the server's welcome, and Prexy records a
  tunnel's clients by ID, because a client that resumes after a short drop
  is a new connection with the old ID. A server with `ssh-agent` can
  therefore welcome a second connection, such as Rex.app's, under the ID of
  the forwarder's, and that connection is then sent the tunnel's
  `connection_requested`. The request names no local target, so what the
  receiver does with it depends on what it knows about that block; Rex.app
  did not create the tunnel. Servers without `ssh-agent` can't do this.
  Blocks created by other means than `session.new_block`, or too long ago
  for Prexy to remember, are not known to Prexy as "not an agent tunnel".
- **A server can make Prexy query it.** Permitted `session.select`
  requests use lookups on the server, as do otherwise allowed
  `client.url.open` requests with session or block metadata. Each lookup
  can start a few processes for an `ssh`, `sbx`, `docker` or `command`
  upstream, up to the per-upstream decision budget. A server that stalls
  can also hold each of its own decisions until the time limit.
- **Log lines can be left out.** A server that floods Prexy with refused
  requests gets a burst of lines and then a slow trickle. The lines left
  out are counted, not shown. Allowed actions, SSH agent forwarders and
  HTTP refusals each have their own budget, so a flood of refusals can't
  hide them.
- **Only API revision 31 was checked.** Upgrading Rex.app or the servers
  keeps working while they still speak revision 31. See
  [Compatibility](compatibility.md).
