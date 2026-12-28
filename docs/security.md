# Security model

This document says what Prexy protects against, what it lets through on
purpose, what it is known not to cover, and which rules its authorization
code must keep. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

The remote Rex server, and every process on it, is hostile. It can send any
message the protocol allows, with any IDs and arguments, in any order, and it
can forge events. It can also send messages the protocol doesn't allow:
malformed JSON, repeated keys, floods, or nothing at all.

Prexy runs on your Mac, which is trusted, and so is the Mac's own local Rex
server, which Prexy does not proxy. Other local users are not trusted with a
Unix-socket listener, which only your user can open. A TCP listener trusts
every local user and process; see [Known gaps](#known-gaps).

The design rule: **Prexy blocks what Rex.app blocks when Remote Control is
off, and lets through what Rex.app lets through then.** On top of that, it is
stricter in three places:

- queued client actions,
- cross-server calls,
- tunnels.

Protocol facts come from the server's `/llms.txt` (Rex 1.0.1, API revision 31)
and from experiments against isolated servers. Rex.app's behaviour is inferred
from documentation; [manual-checklist.md](manual-checklist.md) confirms it.

## Handled by Prexy

| Mechanism | Risk | Prexy |
| --- | --- | --- |
| `client_perform_requested`, from `client.perform`, `rex do` or `rex open` | Any process on the server can have Rex.app run any of its ~230 actions with any arguments, including settings and opening URLs or files. The envelope `session_id`/`block_id` is not checked by the server. | Default deny per host. `session.select` is allowed only when permitted, with exact arguments, and only for the requesting server's own sessions, windows and blocks. The client gets the request rebuilt from the checked values. |
| `client_actions` in a `client.action` result (`rex.client.queue`) | A key bound to a server Lua action returns arbitrary client actions to run. | Filtered with the same policy. The result is rebuilt with only the allowed entries. Only the first 16 are checked; the rest are removed. |
| `client_call_requested` | A Lua action makes your client call any method on another server you're connected to. | Refused. `servers`/`server` are stripped from `client.action`, so the server never learns of other servers. |
| Tunnel `connection_requested` | Makes your client open local connections, for reverse forwards and ssh-agent forwarding. Block ownership can be steered to your client. | Dropped, except on hosts with `"ssh-agent"`, for SSH agent tunnels the requesting client created through Prexy or took over, addressed to that client. Taking over needs the client's own `session.own_block` for that tunnel, not only the server's `block_owner_changed`. A block created through Prexy as something else is never an agent tunnel, whatever ID the server answers with. Reverse forwards stay blocked. |
| `carriers` in the welcome | Points the client at another port (QUIC) that bypasses Prexy. | The welcome is rebuilt from the revision-31 fields without `carriers` and `features`. Unknown fields are not copied. |
| Unknown message, event, session-event and block-event types | New client-execution mechanisms. | Dropped (fail closed). Nothing is forwarded before a valid welcome at revision 31, so the server only sends revision-31 shapes. |
| Ambiguous JSON | The server passes `client.perform` arguments on byte for byte, so any process on it can send a key twice, or in another case. A client that reads the first key where Prexy read the last would act on a value Prexy never checked. | Every message from the server is read strictly: a repeated key at any depth, or a key that differs only in case from a field Prexy reads, makes the message unreadable. Unreadable requests are refused with `bad_request`, unreadable responses are replaced by a local error, the rest is dropped. |
| Cross-host confusion | Session IDs don't say which server they belong to, so server A could name server B's session. | The session must be in the requester's own list, fetched for the decision. A server that lists another server's session ID as its own is not caught: see [Known gaps](#known-gaps). |
| Stalling | A server could hold back its answers to Prexy's queries, or never finish closing Prexy's query connection, to hold a decision open. | The requester has 2 seconds to list its sessions, out of the decision's 5. A decision that is out of time is refused. Prexy never waits for a server to finish closing one of its own connections. |
| Unsolicited and repeated responses | A response the client isn't waiting for, or a second answer to one request, could be taken for the result of another. | A response is delivered only to a waiting request, once. A request id the client reuses while it waits closes the connection. |
| Sequence numbers | Dropped events would show as gaps, and a forged `seq` could make the client skip an event. | Prexy numbers the events it delivers itself. A server `seq` that doesn't rise closes the connection. A response's `seq` is translated, and is never too high. |
| Redirects | A redirect could point Prexy, or the client, at a destination the server chose, such as a service only reachable from your Mac. | Never followed on control connections, never relayed on the other paths (502). |
| Requests from web pages | A browser page could open a connection to `127.0.0.1`, and server-controlled content could run under Prexy's loopback origin. | On TCP listeners Prexy rejects non-loopback `Host` headers (DNS rebinding) and any request with `Origin` or a `Sec-Fetch-*` header, on every path, before contacting the server. Only `/api/control`, `/api/data`, `/api/help` and `/llms.txt` are served, and `/api/control` only as a WebSocket handshake for the control protocol: anything else is answered without contacting the server. Each refusal is logged with its reason, rate-limited. No server header is relayed, the content type is Prexy's, cookies are removed in both directions, and every response is marked inert (`nosniff`, a sandboxing CSP, `Cross-Origin-Resource-Policy: same-origin`, `no-store`). Unix-socket listeners can't be reached by a browser. |
| Resource use | The server decides how many messages, sessions, IDs and tunnels Prexy sees, and so how much it stores, logs and runs. | Everything a server can grow is bounded; [limits.md](limits.md) lists the bounds. That includes the decisions a server can ask for (32 at once, then one per second), the messages on Prexy's own connections (1 MiB), and every log line a server can cause. Reaching a bound refuses, drops or closes. |
| Shutdown | A stopped Prexy that left relayed connections open would leave a path with nothing checking it. | Stopping drops every client and server connection, without a close frame, and waits up to 5 seconds for them. A listener that fails stops Prexy the same way, and Prexy exits with an error so that launchd starts it again. |
| Local socket | A Unix socket that is open to other users for a moment after it is created, or whose mode is changed through a link, lets another local user in. | The socket is created with mode 0600, under a file mode creation mask, and its mode is checked without following links. Prexy warns if other users can write to the socket's directory. |

## Authorization invariants

These are the rules the current code keeps. Any new permission, and any
change to the relay, has to keep them. Each names where it lives.

### Deciding

1. **Default deny.** An action that is not in the `actions` table in
   `internal/proxy/policy.go` is never performed for any host. An action in
   the table is performed only for a host whose `permissions` name it.
   Unknown permission names in the configuration are an error, not ignored.
2. **The zero `Verdict` denies.** Only `allow` makes a verdict that permits.
   A check that returns neither an allowance nor a reason is turned into an
   `internal` refusal by `Decide`.
3. **One decision point for every path.** Direct requests
   (`client_perform_requested`) and queued actions (`client_actions`) go
   through the same `Authorizer.Decide`. A new way for a server to make the
   client act must go through it too, or be dropped.
4. **Arguments are an exact shape.** A check reads its arguments with
   `strictObject`: a JSON object with only the keys the action defines, each
   at most once. IDs must pass `checkID`: the right kind prefix, then ASCII
   letters, digits and hyphens, at most 128 bytes in all.
5. **Limits never turn into allows.** A timeout, a full table, a list that is
   too long or a query that fails ends in a refusal, a drop or a closed
   connection.
6. **A decision that ran out of time is a refusal.** `Decide` bounds every
   decision (5 seconds) and checks the time after the last lookup: when it is
   up, the verdict is a refusal, whatever the lookups returned. A lookup that
   was cut short can look like an empty answer.
   A new check must make its lookups with the context `Decide` gives it.
7. **A host's time is bounded.** The requester has 2 seconds to list its
   sessions. Prexy never waits for a host to finish closing one of Prexy's
   own connections.
8. **Decisions are rationed.** A host gets 32 decisions that ask it at
   once, and one more per second. Past that, and past the first 16
   actions queued in one `client.action` result, Prexy refuses or removes
   without asking. Nothing is cached to save queries: a decision that is
   made asks the host anew.

### Reading and rebuilding

9. **Strict reading.** Every control message from a server is read with
   `decodeMessage` (`strictjson.go`): the same key twice in any object, at
   any depth, or a key that differs only in case from a field Prexy reads,
   is an error. The answers to Prexy's own queries, and what the SSH agent
   watcher reads, are held to the same rule.
10. **The client only receives messages Prexy built.** The envelope is rebuilt
    from `type`, `id`, `seq`, `payload` and `error`. The welcome is rebuilt
    from an allow list of revision-31 fields. An allowed direct action is
    rebuilt with `Verdict.Args`, which the check encoded from the values it
    validated, never with the server's bytes. A `client.action` result is
    rebuilt with only the allowed queued actions, each as `action` and the
    checked `args`. Payloads Prexy has no rule about (an allowed event, the
    result of an ordinary request) pass as the server's JSON after the check
    in invariant 9.
11. **A new permission's check returns the arguments to deliver.** It must
    build them from parsed values with `allow(...)`. It must not pass through
    an argument it did not validate.
12. **Unknown types are dropped.** Message types, event types, session-event
    types and block-event types that are not on the allow lists in
    `events.go` don't reach the client. A dropped request to the client is
    answered with `client.reply`, so that the requester doesn't wait.
13. **Nothing before the welcome.** The server's first message must be a
    valid `welcome` with protocol `rex.control.v1` and `api_revision` 31, and
    it must be the only one. Until then nothing is forwarded. Prexy's own
    connections (the inspector that lists sessions, the SSH agent watcher)
    require revision 31 as well.

### Host isolation

14. **A session is one the requester lists.** A session ID that an action
    names, in its arguments or its envelope, must be in the requesting
    host's session list as fetched for this decision. Windows and blocks
    must be in that session, as the requesting host reports it now.
15. **The other hosts are not asked.** Whether another configured host has
    a session of the same ID is not checked, so a host that is off holds
    nothing up. See [Known gaps](#known-gaps) for what this leaves open.
16. **Cross-server calls stay off.** `client_call_requested` is always
    refused, and `servers`/`server` are removed from the client's
    `client.action`.
17. **Tunnels are per client.** A tunnel's `connection_requested` passes only
    for an SSH agent tunnel that this client created through Prexy or took
    over, addressed to this client, on a host with `ssh-agent`. A client
    takes a tunnel over only by claiming it by name with
    `session.own_block` on the same connection; `block_owner_changed` alone
    grants nothing. A block that `session.new_block` created as something
    else is never recorded as an agent tunnel, and the other way round.
    Client and block IDs are the server's: see [Known gaps](#known-gaps).

### Requests, responses and sequence

18. **Responses answer waiting requests.** Prexy records every request it
    passes on, with what its response needs (`requests.go`). A response to
    anything else is dropped. A request that can't be recorded isn't passed
    on. That is what guarantees that every `client.action` result is
    filtered.
19. **The client's event numbering has no gaps and no jumps.** Prexy numbers
    delivered events itself. A translated response `seq` may be too low after
    1024 separate runs of dropped events, never too high.

### Evidence

20. **Decisions are logged.** Refusals and allowed actions are logged with
    the host, action, requester and reason. The lines one host can cause are rate-limited, with
    separate budgets for refusals and for allowed actions, and a count of
    the lines left out. Every log line whose frequency a host decides goes
    through a limiter (`warn` and `note` in `relay.go`), or carries a
    comment that says what bounds it.
21. **A change to what Prexy lets through needs a test that shows the
    refusal**, for the direct and the queued path, with a repeated key and a
    case variant. Add seeds to the fuzz targets in
    `internal/proxy/fuzz_test.go`.

## Passed through, like Rex.app with Remote Control off

Each of these is a known risk, accepted for now. Rex.app with Remote Control
off is believed to allow all of them.

1. **Key bindings from the server's `init.lua`.** `client.keymap` returns the
   server's merged bindings, which can bind any key to any client action with
   any arguments, such as `client.url.open{url=…}`,
   `client.setting.terminal.shell.command{value=…}` or `client.host.add`.
   Rex.app runs them locally when you press the key. Seen in testing: the
   server returns such bindings unchanged.
   - *Possible fix later:* keep client-action bindings only if Rex.app itself
     sent them in `defaults`/`overrides`.
2. **Prompts (`client_prompt_requested`).** Any process on the server can make
   a `rex.ui` input or pick dialog appear on your Mac, for example by running a
   configured action via `rex do`. Your answer goes back to the server.
   - *Risk:* phishing ("re-enter your password").
   - *Possible fix later:* forward prompts only while your own `client.action`
     is in flight.
3. **Terminal events.**
   - `url_clicked` and `selection_copied` can be faked by any process on the
     server sending mouse `block.event`s through the CLI. Your click isn't
     needed.
   - `clipboard_written` (OSC 52) and `desktop_notification` (OSC 9/777) come
     from program output.
   - What Rex.app does with them depends on its own settings ("Links That Open
     Apps", "Terminal Notifications") and is unverified.
   - *Possible fix later:* forward `url_clicked`/`selection_copied` only after
     your own mouse release on that block, and drop `clipboard_written`.
4. **Escape sequences in the terminal stream.** `/api/data` carries raw VT
   output that Rex.app renders with Ghostty:
   - OSC 8 links,
   - OSC 52 clipboard writes,
   - OSC 9 notifications,
   - title changes,
   - anything else the emulator acts on.

   Prexy does not parse the stream. Doing so would add latency and break data
   resume, which counts bytes exactly.
5. **Host lists (`hosts_changed`, `hosts.list`).** A server can declare hosts,
   including `ssh://-oProxyCommand=…` endpoints. Rex.app reads hosts from its
   home server (your Mac), so remote lists shouldn't be used.
6. **`rex open FILE` downloads.** These arrive as `client.url.open`, so Prexy
   refuses them. Rex.app-initiated downloads and uploads still work.
7. **The contents of allowed events and ordinary results.** Prexy checks
   their type and that no key repeats, not their fields.

## SSH agent forwarding (`"ssh-agent"`)

- **On these hosts, Prexy forwards your agent into every session while it
  runs**, using Rex's own `rex forward ssh-agent`.
- **Exposure is `ssh -A`'s, made permanent.** Any process running as the
  server's account, or as root, can have your agent sign for as long as your
  Mac is up and connected. It can't read your keys.
- **What limits the damage:**
  - Confirmation per use (`ssh-add -c`, 1Password, Secretive). The prompt
    can't say which host asked.
  - A separate agent with only the needed keys, set through
    `ssh_agent_socket`.
- **What the host learns:** it doesn't see your local agent path, because
  Prexy removes `client_target`.
- **What the host can make your Mac run:** one `rex` process per session it
  lists, up to 32 per host, started at most one per second per host after a
  first 32. Hosts don't share a pool, so one host can't take another's. A
  session list or event that is malformed, has an invalid or repeated ID,
  or lists more than 1024 sessions changes nothing; Prexy reads the list
  again after a delay.
- **Which tunnels Prexy remembers:** at most 256 per host, and 4 clients per
  tunnel. An older one counts as not created through Prexy: its connection
  requests are dropped until its forwarder creates a new tunnel. A tunnel
  Prexy can't record fails the request that created it.
- **Taking a tunnel over:** a forwarder that was disconnected for longer
  than the server keeps a client comes back as a new client and claims its
  tunnel with `session.own_block`. Prexy follows the owner change only for
  a tunnel the connection claimed by name, the newest 64 claims.
- **Blocks that are not agent tunnels:** Prexy remembers the newest 1024
  blocks per host that `session.new_block` created as something else, such
  as a port forward. The server can't pass one of them off as a new agent
  tunnel to get its connection requests through.

## Known gaps

- **No typing guard.** An allowed `session.select` can switch your view while
  you're typing. Prexy only sees input sent to proxied servers, so a guard
  would be partial.
- **Hosts that bypass Prexy aren't protected.** Rex.app's Remote Control switch
  is global, so a host reached directly gets full remote control. With an
  `ssh`, `sbx`, `docker` or `command` upstream, the Rex server listens
  only on its Unix socket, and nothing on the network can reach it. This
  holds only once its `--extra-listen`/`--allow-anonymous` listener and any
  published port are gone. Processes inside the sandbox can still use the
  socket; they are the untrusted side either way.
- **An `ssh`, `sbx` or `docker` host names its own socket.** Prexy asks the `rex` on
  the host for the socket and puts the answer into the command it runs for
  each connection. It accepts only an absolute path of letters, digits and
  `. _ + @ - /`, so the answer can't add an option, a second command or a
  `socat` address. Within that, the host chooses which socket on its own
  machine Prexy connects to. Set `socket` to choose it yourself.
- **An `ssh` host keeps one SSH connection open.** Prexy shares a connection
  per host, with its control socket in `~/.prexy/ssh` (mode `0700`). It
  stays for 10 minutes after its last use, also after Prexy stops. Any
  process running as you can run commands on the host over it without
  logging in again, as it can with your key or agent.
- **A host can list a session that isn't its own.** Prexy takes a host's
  session list as the host's word and does not ask the other hosts. A host
  with `session.select` that learns the ID of a session on another server,
  proxied or not, can list it and ask to select it, and Prexy allows the
  request. Two things stand against that: session IDs are unguessable
  (UUIDv7), and Rex.app is expected to route `session.select` to the server
  whose connection asked, where the session doesn't exist; checklist item 3
  verifies this. Until 2026-12 Prexy also asked every other configured
  host; that check was removed because one host being off, or misbehaving,
  blocked `session.select` on all the others.
- **Your local server's sessions aren't known to Prexy.** The same holds
  for them as for another proxied host's.
- **TCP listeners accept every local user and process.** Prexy warns about
  each one at startup. A browser that sends neither `Origin` nor a
  `Sec-Fetch-*` header can still load `/llms.txt` or `/api/help` from a TCP
  listener; it gets inert text or JSON. Unix-socket listeners have neither
  problem.
- **SSH agent forwarders are capped per host, not in total.** A host with
  more than 32 sessions gets forwarding in 32 of them, and a host with more
  than 1024 gets none. Each host with `ssh-agent` can make Prexy run 32
  `rex` processes, and for an `ssh`, `sbx`, `docker` or `command` upstream as many of
  its command, so
  the total grows with the number of such hosts you configure.
- **An `ssh-agent` host decides which of its connections is a tunnel's
  client.** Client IDs come from the server's welcome, and Prexy records a
  tunnel's clients by ID, because a client that resumes after a short drop
  is a new connection with the old ID. A host with `ssh-agent` can
  therefore welcome a second connection, such as Rex.app's, under the ID of
  the forwarder's, and that connection is then sent the tunnel's
  `connection_requested`. The request names no local target, so what the
  receiver does with it depends on what it knows about that block; Rex.app
  did not create the tunnel. Hosts without `ssh-agent` can't do this.
  Blocks created by other means than `session.new_block`, or more than 1024
  blocks ago, are not known to Prexy as "not an agent tunnel".
- **A host can make Prexy query it.** Each decision on a permitted
  action connects to the host that asked. A host with `session.select` can
  cause 32 such decisions at once and one per second after, each a few
  processes if it is an `ssh`, `sbx`, `docker` or `command` upstream. A
  host that stalls can also hold each of its own decisions for up to 5
  seconds.
- **Log lines can be left out.** A host that floods Prexy with refused
  requests gets 60 lines at once and then one per 10 seconds. The lines left
  out are counted, not shown. Allowed actions have their own budget, so a
  flood of refusals can't hide them. Lines about SSH agent forwarders and
  about refused or failed HTTP requests have budgets of their own too.
- **A local program can use up the log budget for HTTP refusals** on a TCP
  listener, and so hide the line that says why Rex.app was refused. Unix
  sockets take requests only from you.
- **Only API revision 31 was checked.** Upgrading Rex.app or the servers
  keeps working while they still speak revision 31. To move Prexy to a newer
  revision, follow [protocol-upgrade.md](protocol-upgrade.md).

## Observed with Rex.app 1.0.0 (2026-12-15)

These results come from a live session with Rex.app behind Prexy, with
Remote Control on and an sbx sandbox as the upstream. **They predate the hardening in
the first public release**: at the time Prexy forwarded allowed messages as
the server sent them and did not yet check the welcome. What they say about
Rex.app still stands. What the hardening changed for Rex.app is listed in
the next section.

- **Direct requests:**
  - `client.url.open`, `rex open`, `client.tab.new` and
    `client.setting.*` were refused by Prexy, and nothing happened on the Mac.
  - `session.select` with a made-up session was refused, with extra arguments
    got `bad_request`, and with a foreign window got `not_found`.
  - `session.select` of the host's own session, with and without
    `window_id`, was performed by Rex.app.
  - The connection stayed up throughout.
- **Prompts:** Rex.app received a `rex.ui.input` prompt started by
  `rex do` on the server and answered it immediately without showing it. The
  fake-dialog risk (item 2 above) does not apply to Rex.app 1.0.0.
- **Keybindings and queued actions:** Rex.app never sent `client.action` to
  the remote server, even for that server's existing bindings. Rex.app takes
  its keymap and Lua actions from the Mac's home server, so a remote server's
  `init.lua` bindings (item 1) and `rex.client.queue` results can't be
  triggered by key presses. Prexy's filter for queued actions stays as
  defence in depth and is covered by the integration tests.
- **OSC 52 in program output:** this set the Mac clipboard. It is passed
  through by design (item 3), so a remote program can write your clipboard.
- **OSC 9 and OSC 777 notifications:** no notification was shown, which
  points to Rex.app or macOS settings, since Prexy passes them through.
- **Still unverified then, and now:**
  - forged `url_clicked` events;
  - a `session.select` from one proxied host naming another proxied host's
    session (covered only by the integration tests);
  - reconnecting after sleep.

## Not yet verified against Rex.app

The automated tests run against a real Rex server (1.0.1) and a Go stand-in
for the client. The behaviours below are new in the first public release and
have not been tried with the real Rex.app.
[manual-checklist.md](manual-checklist.md) has a check for each.

- **The `ssh`, `sbx` and `docker` upstreams.** They were tried on Linux
  only: `ssh` against a local SSH server, `docker` against a local
  container, and `sbx` not at all, only through a stand-in that takes
  `sbx exec NAME COMMAND…`. Not tried: the real `sbx`, macOS, launchd's
  environment, and Rex.app's many connections at once over one shared SSH
  connection.
- **Browser headers.** Whether Rex.app sends `Origin` or a `Sec-Fetch-*`
  header. If it does, a TCP listener answers it with 403 and logs
  `refused a request` with the header's name. Unix-socket listeners are
  unaffected.
- **The control handshake.** That Rex.app's request to `/api/control` passes
  the check Prexy now makes before it contacts the server: a WebSocket
  handshake of version 13 that offers `rex.control.v1`. If not, Prexy
  answers 426 or 400 and logs why.
- **Time limits against real hosts.** Whether 2 seconds is enough for a
  host behind a slow command, such as `ssh` without connection sharing,
  to list its sessions. If not, `session.select` is refused with `internal`
  for that host.
  For an `ssh`, `sbx` or `docker` host, the first connection also waits for
  the host to name its socket. The question carries on after the 2 seconds,
  so the next attempt finds the answer.
- **The decision limit.** Whether ordinary use of `rex do session.select`
  ever needs more than 32 decisions at once and one per second after.
- **HTTP paths and types.** Whether Rex.app needs `/llms.txt` or
  `/llms.html`, and whether it minds the content types Prexy sets.
- **Rebuilt messages.** How Rex.app takes a welcome and envelopes without
  the fields Prexy doesn't know.
- **Local errors.** How Rex.app shows Prexy's own error responses: `internal`
  with status 502 for an answer Prexy couldn't read, `conflict` with status
  409 past 1024 waiting requests.
- **Closes.** What Rex.app does after a close with status 1002 or 1008.
- **Conservative response `seq`.** Whether Rex.app is unaffected by a
  response `seq` that is lower than the exact one.
- **Restart.** That Rex.app reconnects, and resumes the same client, after
  Prexy drops its connections on stop or restart.
- **Request concurrency.** How many requests Rex.app keeps waiting at once,
  against the limit of 1024.
- **`prexy setup` under Homebrew on a real Mac**, including `prexy start`
  after `brew upgrade`.
- **A real host with more than 32 sessions** and the `ssh-agent` permission.
- **Listener failure under launchd.** That launchd restarts Prexy after it
  exits with an error because a listener failed. The exit is tested; the
  restart is launchd's.
