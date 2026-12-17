# Threat review (MVP)

Threat model: the remote Rex server, and every process on it, is hostile. It
can send any message the protocol allows, with any IDs and arguments, and it
can forge events. prexy runs on your Mac, which is trusted, and so is the Mac's
own local Rex server, which prexy does not proxy.

The design rule agreed for the MVP: **prexy blocks what Rex.app blocks when
Remote Control is off, and lets through what Rex.app lets through then.** On
top of that, it is stricter in three places that GOAL.md calls out:

- queued client actions,
- cross-server calls,
- tunnels.

Protocol facts come from the server's `/llms.txt` (Rex 1.0.1, API revision 31)
and from experiments against isolated servers. Rex.app's behaviour is inferred
from documentation; [manual-checklist.md](manual-checklist.md) confirms it.

## Handled by prexy

| Mechanism | Risk | prexy |
| --- | --- | --- |
| `client_perform_requested`, from `client.perform`, `rex do` or `rex open` | Any process on the server can have Rex.app run any of its ~230 actions with any arguments, including settings and opening URLs or files. The envelope `session_id`/`block_id` is not checked by the server. | Default deny per host. `session.select` is allowed only when permitted, with exact arguments, and only for the requesting server's own sessions, windows and blocks. |
| `client_actions` in a `client.action` result (`rex.client.queue`) | A key bound to a server Lua action returns arbitrary client actions to run. | Filtered with the same policy. |
| `client_call_requested` | A Lua action makes your client call any method on another server you're connected to. | Refused. `servers`/`server` are stripped from `client.action`, so the server never learns of other servers. |
| Tunnel `connection_requested` | Makes your client open local connections, for reverse forwards and ssh-agent forwarding. Block ownership can be steered to your client. | Dropped, except on hosts with `"ssh-agent"`, for SSH agent tunnels the requesting client created through prexy, addressed to that client. Reverse forwards stay blocked. |
| `carriers` in the welcome | Points the client at another port (QUIC) that bypasses prexy. | Removed, together with `features`. |
| Unknown message, event and block-event types | New client-execution mechanisms. | Dropped (fail closed). The revision is pinned, so the server only sends revision-31 shapes. |
| Cross-host confusion | Session IDs don't say which server they belong to, so server A could name server B's session. | Checked live against the requester, and against every other configured upstream (or its last known list). A server that claims another server's session only causes refusals. |
| Requests from web pages | A browser page could open a connection to `127.0.0.1`. | prexy listens on loopback only, rejects non-loopback `Host` headers (DNS rebinding), rejects a WebSocket `Origin` that doesn't match, and refuses `Origin`-bearing requests on the other paths. |

## Passed through, like Rex.app with Remote Control off

Each of these is a known risk, accepted for the MVP. Rex.app with Remote
Control off is believed to allow all of them.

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

   prexy does not parse the stream. Doing so would add latency and break data
   resume, which counts bytes exactly.
5. **Host lists (`hosts_changed`, `hosts.list`).** A server can declare hosts,
   including `ssh://-oProxyCommand=…` endpoints. Rex.app reads hosts from its
   home server (your Mac), so remote lists shouldn't be used.
6. **`rex open FILE` downloads.** These arrive as `client.url.open`, so prexy
   refuses them. Rex.app-initiated downloads and uploads still work.

## SSH agent forwarding (`"ssh-agent"`)

- **On these hosts, prexy forwards your agent into every session while it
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
  prexy removes `client_target`.

## Known gaps

- **No typing guard.** An allowed `session.select` can switch your view while
  you're typing. prexy only sees input sent to proxied servers, so a guard
  would be partial.
- **Command upstreams remove the bypass.** With a `command` upstream
  (`sbx exec …` or `ssh … socat`), the Rex server listens only on its Unix
  socket, and nothing on the network can reach it. This holds only once its
  `--extra-listen`/`--allow-anonymous` listener and any published port are
  gone. Processes inside the sandbox can still use the socket; they are the
  untrusted side either way.
- **Hosts that bypass prexy aren't protected.** Rex.app's Remote Control switch
  is global, so a host reached directly gets full remote control.
- **A malicious server can block navigation on other hosts.** If it claims
  another host's session IDs, prexy refuses `session.select` for those
  sessions on both hosts (fail closed).
- **Your local server's sessions aren't known to prexy.** prexy relies on
  session IDs being unguessable (UUIDv7) for sessions it never sees. It also
  relies on Rex.app routing `session.select` to the server whose connection
  asked; checklist item 3 verifies this.
- **Only the protocol version above was checked.** Upgrading Rex.app or the
  servers to a newer API revision keeps working, because prexy pins revision
  31. To use a newer revision, review its new messages and update the allow
  lists in `internal/proxy/events.go`.

## Observed with Rex.app 1.0.0 (2026-12-15)

These results come from a live session with Rex.app behind prexy, with
Remote Control on and Boxy as the upstream.

- **Direct requests:**
  - `client.url.open`, `rex open`, `client.tab.new` and
    `client.setting.*` were refused by prexy, and nothing happened on the Mac.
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
  triggered by key presses. prexy's filter for queued actions stays as
  defence in depth and is covered by the integration tests.
- **OSC 52 in program output:** this set the Mac clipboard. It is passed
  through by design (item 3), so a remote program can write your clipboard.
- **OSC 9 and OSC 777 notifications:** no notification was shown, which
  points to Rex.app or macOS settings, since prexy passes them through.
- **Still unverified:**
  - forged `url_clicked` events;
  - a `session.select` from one proxied host naming another proxied host's
    session (covered only by the integration tests);
  - reconnecting after sleep.
