# Manual checklist with Rex.app

Use this maintainer checklist with the real Rex.app before release and
after upgrading Rex. The automated tests use a Go stand-in for the app.
Run Prexy in the foreground with `prexy run -v` for debug logs. Use the
LaunchAgent for the service-specific checks and stop the foreground process
first so that it releases the listener.

Setup: one disposable remote server (call it `sandbox`) behind Prexy, with a
Unix-socket listener:

```toml
[[upstream]]
name = "sandbox"
listen = "~/.prexy/sandbox.sock"
ssh = { host = "sandbox" }
permissions = ["session.select"]
```

Add it to Rex.app with the socket's absolute path as the endpoint and
enable Remote Control. Create two sessions on the sandbox. In a terminal
there, use `rex client ls --short=false` to find Rex.app's client ID and
`rex ls --short=false` to find the full session IDs. In the commands
below, substitute the client ID for `APP`.

Record each result with the date and the versions of Rex.app, the Rex
server, and Prexy. See [Rex.app observations and remaining checks](security.md#observed-with-rexapp-100-2026-12-15).

## Basic compatibility

1. **Connecting.** Rex.app connects through Prexy. Sessions, tabs, panes,
   typing, scrolling, copy and paste, and resizing all work as they do
   directly, and keybindings behave normally.
2. **Reconnecting.** Sleep the Mac or cut the network for under 60 s. Rex.app
   resumes the same client ID in `rex client ls --short=false`.

## Allowed action

3. **Selecting a session.** Run
   `rex -C 'APP' do session.select session_id='SANDBOX_SESSION_ID'` for
   the session that isn't focused. Rex.app switches to that session and
   Prexy logs `allowed client action`.

## Refusals

4. **Wording.** `rex -C APP do client.url.open url=https://example.com` prints
   `Error: Prexy does not permit host "sandbox" …`. Prexy logs
   `refused client action`. Nothing opens.
5. **Rex.app's own refusal text.** Turn Remote Control **off** and repeat
   step 3. Prexy allows the request, so the refusal printed comes from Rex.app
   itself. Record its text and code. Turn Remote Control back on.
6. **Other host's session.** Run step 3 with a session ID from your Mac
   or another host that the sandbox doesn't list. Check that the request
   is refused.

## Features to check with Remote Control off

7. **Server keybindings.** Add `rex.bind("ctrl+shift+u", "client.url.open", { url = "https://example.com" })`
   to the sandbox's `init.lua` and run `rex config reload`. Does pressing the
   key with Remote Control off open the URL? Does it with it on?
8. **Queued actions.** Add an action that calls
   `rex.client.queue("client.url.open", { url = "https://example.com" })` and
   bind it to a key. Pressing the key should open nothing. If Rex.app
   invokes the sandbox action, look for `removed queued client action`
   in Prexy's log. Record whether the action was invoked.
9. **Prompts.** Add an action calling `rex.ui.input{ title = "test" }`. Running
   it from the sandbox with `rex do` may show a dialog in Rex.app. Record
   whether the app shows it, answers automatically, or gives an error.
   If it shows a dialog, check whether it identifies the remote host.
10. **Clipboard (OSC 52).** On the sandbox, run
    `printf '\e]52;c;%s\a' "$(printf hello | base64)"`. Does the Mac clipboard
    change?
11. **Desktop notifications (OSC 9).** On the sandbox, run `printf '\e]9;hello\a'`.
    Does a notification appear?
12. **Forged link click.** Send mouse events to a pane showing a URL with
    `rex api call block.event` (press and release on the link). Does Rex.app
    open the link?

## Cut-off paths

13. **Cross-server calls.** Add an action using `rex.server("x")` and bind it
    to a key. Pressing the key logs
    `stripped cross-server fields from client.action` if Rex.app sends
    `servers`.
14. **Reverse forwards.** From the machine running Prexy, target Prexy's
    listener with `rex forward new -R` and try to use the forward.
    Check that the connection fails and that Prexy logs a dropped
    `connection_requested` event.
15. **Unexpected traffic.** Scan Prexy's log for `dropped unknown message`,
    `dropped malformed message` or `dropped event` lines you didn't cause.
    They point to protocol traffic the allow lists don't know about.

## Rebuilt messages and the HTTP edge

16. **Rebuilt welcome and envelopes.** Prexy now sends Rex.app a welcome with
    only the revision-31 fields it knows, and envelopes with only `type`,
    `id`, `seq`, `payload` and `error`. Step 1 and step 2 passing is the
    evidence. Use the app for a while: open and close sessions, tabs and
    panes, rename a session, and watch for anything that stays stale or
    fails without a line in Prexy's log.
17. **HTTP paths and content types.** Prexy serves only `/api/control`,
    `/api/data`, `/api/help` and `/llms.txt`, with content types it sets
    itself, and answers `/llms.html` with 404. Does anything in Rex.app fail
    to load, such as built-in help or API documentation for the host?
18. **Browser headers.** Find out whether Rex.app sends `Origin` or a
    `Sec-Fetch-*` header. Run `nc -l 127.0.0.1 47399`, add a host with the
    endpoint `http://127.0.0.1:47399` in Rex.app, and read the request
    headers `nc` prints. Remove the host afterwards.
    - If none of them is sent, continue to step 19 to test connectivity.
    - If one is sent, Prexy answers Rex.app with 403 on a TCP listener, and
      only Unix sockets work. Record which header. Prexy's log names it
      too, in a `refused a request` line with `status=403`.
19. **TCP listener.** Add a second upstream for the sandbox with
    `listen = "127.0.0.1:47312"` and add it to Rex.app as
    `http://127.0.0.1:47312`. Prexy logs the warning
    `a TCP listener accepts every local user and process` at startup. Does
    Rex.app connect? This confirms step 18. Remove the upstream afterwards.

## Stopping and restarting

20. **Restart with Rex.app connected.** Run `prexy start` (or stop and start
    `prexy run`). Prexy drops its connections without a close frame. Rex.app
    should show the host as disconnected, reconnect by itself once Prexy is
    back, and resume the same client ID in `rex client ls --short=false`.
    Check that programs already running are still there.
21. **Stop.** After `prexy stop`, Prexy's log has no
    `connections were still open when Prexy stopped` line.

## Other hosts

Add a second proxied host, `other`, with `permissions = ["session.select"]`.

22. **Another proxied host's session.** On the sandbox, repeat step 3 with
    a session ID from `other`. Check for a refusal saying that the session
    is missing from the sandbox's session list.
23. **A host that is off.** Stop `other`'s Rex server, or make it
    unreachable. Repeat step 3. It still succeeds: one host being off does
    not hold up the others.
24. **`may_be_offline` in an old configuration.** Add `may_be_offline = true`
    to an upstream and run `prexy setup`. It stops with an error that says
    the key is no longer used.

## Limits

25. **Request concurrency.** Use Rex.app heavily for a while, with many
    sessions and panes. Prexy's log must not show
    `refused a client request: too many wait for the upstream's response`.
    If it does, Rex.app keeps more than 1024 requests waiting, and the limit
    is too low.
26. **More than 32 sessions with `ssh-agent`.** Give the sandbox
    `permissions = ["session.select", "ssh-agent"]` and create 40 sessions.
    - Prexy logs `SSH agent forwarding: forwarder limit reached` with
      `limit="per host"`.
    - `ssh-add -l` works in the terminals of 32 sessions.
    - Close a few sessions that have the agent. Within about 5 seconds, the
      same number of waiting sessions get it.
    - Rex.app stays responsive throughout.

## Installation

27. **Homebrew.** On a Mac: `brew install codetales/tap/prexy`, write the
    configuration, and run `prexy setup`. The `program:` line it prints
    should be the path through `opt` (`…/opt/prexy/bin/prexy`), not through
    `Cellar`. `prexy status` says `running`.
28. **Upgrade.** After `brew upgrade prexy`, run `prexy start`. `prexy status`
    says `running`, and the `listening` lines in the log are new. Rex.app
    reconnects as in step 20.

## Needs a test server

A real Rex server doesn't produce these, so they need a stub upstream that
sends the message by hand. The tests in
`internal/proxy/relay_wire_test.go` show the shapes. Each asks how Rex.app
reacts, not whether Prexy does its part, which the automated tests cover.

29. **Local 502.** The stub answers a request with a response that has a
    repeated key. Prexy sends Rex.app an error response with code `internal`
    and status 502. Does Rex.app show an error, retry, or carry on?
30. **Local 409.** The stub never answers. After 1024 waiting requests Prexy
    answers with code `conflict` and status 409. How does Rex.app take it?
31. **Close with 1002.** The stub sends a second `welcome`, or an event whose
    `seq` doesn't rise. Prexy closes with status 1002. Does Rex.app
    reconnect, and how often?
32. **Close with 1008.** The stub's `welcome` has `api_revision` 30. Prexy
    closes with status 1008 and a reason that names the revisions. Does
    Rex.app show the reason? Does it keep retrying?
33. **Conservative response `seq`.** After more than 1024 separate runs of
    dropped events on one connection, the `seq` on a response to an old
    request can be lower than the exact value. Does Rex.app's view stay
    correct?

## Time limits, decision limit and tunnels

34. **Control handshake.** Prexy contacts the server only for a WebSocket
    handshake of version 13 that offers `rex.control.v1`. Step 1 passing is
    the evidence. If Rex.app can't connect, look for `refused a request`
    with `status=426` or `status=400` in Prexy's log.
35. **Slow hosts.** With an upstream whose command is slow to connect, such
    as a `command` that runs `ssh` without connection sharing, repeat step 3
    a few times. A host
    has 2 seconds to list its sessions. If Prexy refuses with "could not
    list the sessions" or "ran out of time", record how long
    `time ssh devbox true` takes.
36. **Decision limit.** On the sandbox, send a short burst of more than
    32 requests from step 3. Look for "asked for too many actions in a
    short time" during the burst. The budget replenishes by one request
    per second, so the count depends on how quickly requests arrive.
37. **Agent forward after a long drop.** With `ssh-agent` on the sandbox and
    a session open, cut the connection to the sandbox for more than 60 s,
    then restore it. Prexy logs `SSH agent forward taken over`, and
    `ssh-add -l` works again in the session that existed before the drop.
38. **`ssh` upstream.** With the setup above, Prexy's log has one
    `found the server's socket` line with the whole command. Open several
    terminals at once: all connect, and
    `ssh -o ControlPath=~/.prexy/ssh/%C -O check sandbox` says
    `Master running`. Restart the Rex server on the sandbox: Rex.app
    reconnects.
39. **`sbx` and `docker` upstreams.** Add an upstream with
    `sbx = { sandbox = "…" }` and one with
    `docker = { container = "…", user = "…" }`. Each connects, and Prexy logs
    the command it built. After closing a terminal in Rex.app, no `socat`
    for it is left in the sandbox or the container.
40. **Programs off the `PATH`.** On a host where `ssh HOST which rex socat`
    finds nothing, the upstream fails with an error that starts with
    `asking for the server's socket`. With `rex_path` and `socat_path` set,
    it connects.
41. **Restart after an error exit.** Run
    `launchctl kill SIGKILL gui/$(id -u)/local.prexy`. That ends Prexy the
    way a failed listener does, as far as launchd can tell: without a
    successful exit. `prexy status` says `running` again within about 10
    seconds.

## Rex open permissions

Run these checks with Prexy and Rex.app on the same Mac and a disposable
upstream. Enable Remote Control and set the upstream's open permissions
using the [example configuration](open-permissions.md#example-configuration).

42. **Web opens.** Run `rex open 'https://github.com/login/device?test=keep#check'`
    on the upstream. Confirm that Rex.app hands the URL, including the
    query and fragment, to the browser. Try a different GitHub path and
    check for a Prexy refusal. Check that neither suffix appears in
    Prexy's action logs.
43. **Forwarded opens.** Run a test HTTP server on port 5173 on the
    upstream's loopback. With `local_forwards = [5173]` and
    `localhost = { http = [5173] }`, wait for `local forward ready` in
    Prexy's log. Run
    `rex open 'http://localhost:5173/dashboard?test=keep#check'` on the
    upstream and confirm the browser requests the test server through
    the Mac-side address in the log. Repeat with `local_forwards` removed
    and Prexy restarted. Expect a refusal and no browser tab.
44. **File and queued opens.** With `file = true`, use `rex open` on a
    disposable file on the upstream and confirm Rex.app opens it.
    Repeat with `file = false` and expect a refusal. Use step 8 to
    queue an allowed URL and a refused URL. If Rex.app invokes the
    upstream action, check that only the allowed URL opens. Record
    whether Rex.app invoked the action.
