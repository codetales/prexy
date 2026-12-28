# Compatibility

## Supported versions

Prexy supports exactly one revision of Rex's control API: revision 31.
Rex.app and the Rex server must both support it. `rex version` prints the
revisions a build supports, for example `api: revision 31 (supports 0 to
31)`. A newer Rex keeps working with Prexy for as long as it still speaks
revision 31.

Prexy closes a connection that settles on another revision, and its log
says `no common API revision`.

## What the automated tests cover

The tests run Prexy against a real Rex server (1.0.1) on Linux, with a Go
stand-in for Rex.app. They cover what Prexy allows, refuses, drops and
rebuilds. They can't show how Rex.app reacts to what Prexy sends it. The
tests that need a Rex server run on Linux only, and nothing automated
exercises launchd or Homebrew.

## Checked with Rex.app

### Rex.app 1.0.0, 2026-12-15

These results come from a live session with Rex.app behind a Prexy build
from before the first release, with Remote Control on. The upstream was an
sbx sandbox reached through a `command` upstream that ran `sbx exec`; the
`sbx` upstream type did not exist yet. That build did not yet rebuild messages strictly, verify
the welcome, or have the `open` permission. Nothing below has been
repeated with a released build.

- **Direct requests:**
  - `client.url.open`, `rex open`, `client.tab.new` and
    `client.setting.*` were refused by Prexy, and nothing happened on the Mac.
  - `session.select` with a made-up session was refused, with extra arguments
    got `bad_request`, and with a foreign window got `not_found`.
  - `session.select` of the server's own session, with and without
    `window_id`, was performed by Rex.app.
  - The connection stayed up throughout.
- **Prompts:** Rex.app received a `rex.ui.input` prompt started by
  `rex do` on the server and answered it immediately without showing it. The
  [fake-dialog risk](security.md#traffic-that-still-reaches-rexapp) does not apply to Rex.app 1.0.0.
- **Keybindings and queued actions:** Rex.app never sent `client.action` to
  the remote server, even for that server's existing bindings. Rex.app takes
  its keymap and Lua actions from the Mac's home server, so a remote server's
  `init.lua` [bindings](security.md#traffic-that-still-reaches-rexapp) and `rex.client.queue` results can't be
  triggered by key presses. Prexy's filter for queued actions stays as
  defence in depth and is covered by the integration tests.
- **OSC 52 in program output:** this set the Mac clipboard. It is passed
  through [by design](security.md#traffic-that-still-reaches-rexapp), so a remote program can write your clipboard.
- **OSC 9 and OSC 777 notifications:** no notification was shown, which
  points to Rex.app or macOS settings, since Prexy passes them through.
- **Not checked in that session:**
  - forged `url_clicked` events;
  - how Rex.app routes an allowed `session.select` when the requesting
    server reports a session that also exists on another server. Integration
    tests cover Prexy's decision on a request for a session missing from
    the requesting server's list;
  - reconnecting after sleep.

## Not yet checked with Rex.app

The behaviours below still need a check with the real Rex.app.
[manual-checklist.md](manual-checklist.md) has a check for each, and
[Limits](limits.md) has the bounds they mention.

- **The `ssh`, `sbx` and `docker` upstreams.** They were tried on Linux
  only: `ssh` against a local SSH server, `docker` against a local
  container, and `sbx` against a stand-in that takes
  `sbx exec NAME COMMAND…`. Not tried: the `sbx` upstream type with the
  real `sbx`, macOS, launchd's
  environment, and Rex.app's many connections at once over one shared SSH
  connection.
- **Browser headers.** Whether Rex.app sends `Origin` or a `Sec-Fetch-*`
  header. If it does, a TCP listener answers it with 403 and logs
  `refused a request` with the header's name. Unix-socket listeners are
  unaffected.
- **The control handshake.** That Rex.app's request to `/api/control` passes
  the check Prexy makes before it contacts the server: a WebSocket
  handshake of version 13 that offers `rex.control.v1`. If not, Prexy
  answers 426 or 400 and logs why.
- **Time limits against real servers.** Whether 2 seconds is enough for a
  server behind a slow command, such as `ssh` without connection sharing,
  to list its sessions. If not, `session.select` is refused with `internal`
  for that upstream.
  For an `ssh`, `sbx` or `docker` upstream, the first connection also waits
  for the server to name its socket. The question carries on after the 2 seconds,
  so the next attempt finds the answer.
- **The decision limit.** Whether ordinary use of `rex do session.select`
  and `rex open` ever exceeds the shared per-upstream burst of 32
  authorizations and the refill of one per second.
- **Allowed URL opens.** The Linux integration test observed the
  `client.url.open` arguments with a stand-in client and reached the
  upstream service through the forwarded port. Mac-side browser and file
  handling still need verification with Rex.app, using the
  [open checks](manual-checklist.md#rex-open-permissions) in the checklist.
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
- **A real server with more than 32 sessions** and the `ssh-agent` permission.
- **Listener failure under launchd.** That launchd restarts Prexy after it
  exits with an error because a listener failed. The exit is tested; the
  restart is launchd's.
