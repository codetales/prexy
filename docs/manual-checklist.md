# Manual checklist with Rex.app

This list is for whoever maintains Prexy, not for its users. The automated
tests use a Go stand-in for Rex.app, so what the real app does has to be
checked by hand. Run the list once with the real app, and again after
upgrading Rex. Run Prexy with `-v` and keep its log
open.

Setup: one disposable remote server (call it `sandbox`) behind Prexy, with a
Unix-socket listener:

```toml
[[upstream]]
name = "sandbox"
listen = "~/.prexy/sandbox.sock"
ssh = { host = "sandbox" }
permissions = ["session.select"]
```

Add it to Rex.app with the socket's absolute path as the endpoint. Rex.app's
Remote Control should be **on**. In a terminal on the sandbox, `rex clients`
shows Rex.app's client ID; use it as `APP` below.

Items marked **(new)** cover behaviour that has not yet been tried with the
real Rex.app. Record each result in [security.md](security.md), under
"Observed with Rex.app", with the date and the versions of Rex.app and Prexy.

## Basic compatibility

1. **Connecting.** Rex.app connects through Prexy. Sessions, tabs, panes,
   typing, scrolling, copy and paste, and resizing all work as they do
   directly, and keybindings behave normally.
2. **Reconnecting.** Sleep the Mac or cut the network for under 60 s. Rex.app
   resumes the same client: `rex clients` on the sandbox shows the same ID.

## Allowed action

3. **Selecting a session.** `rex -C APP do session.select session_id=<a sandbox session>`
   switches Rex.app to that session. Prexy logs `allowed client action`.
   Record whether Rex.app knew which server the session belonged to.

## Refusals

4. **Wording.** `rex -C APP do client.url.open url=https://example.com` prints
   `Error: Prexy does not permit host "sandbox" …`. Prexy logs
   `refused client action`. Nothing opens.
5. **Rex.app's own refusal text.** Turn Remote Control **off** and repeat
   step 3. Prexy allows the request, so the refusal printed comes from Rex.app
   itself. Record its text and code. Turn Remote Control back on.
6. **Other host's session.** `rex -C APP do session.select session_id=<a session on your Mac or another host>`
   is refused.

## Things Rex.app is believed to allow with Remote Control off

7. **Server keybindings.** Add `rex.bind("ctrl+shift+u", "client.url.open", { url = "https://example.com" })`
   to the sandbox's `init.lua` and run `rex server reload`. Does pressing the
   key with Remote Control off open the URL? Does it with it on?
8. **Queued actions.** Add an action that calls
   `rex.client.queue("client.url.open", { url = "https://example.com" })` and
   bind it to a key. Pressing the key opens nothing, and Prexy logs
   `removed queued client action`.
9. **Prompts.** Add an action calling `rex.ui.input{ title = "test" }`. Running
   it from the sandbox with `rex do <action>` shows a dialog in Rex.app. Is the
   dialog marked as coming from the remote host?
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
14. **Reverse forwards.** `rex forward -R` from the sandbox fails, and Prexy
    logs `dropped event` with `connection_requested` in the event name.
15. **Unexpected traffic.** Scan Prexy's log for `dropped unknown message`,
    `dropped malformed message` or `dropped event` lines you didn't cause.
    They point to protocol traffic the allow lists don't know about.

## Rebuilt messages and the HTTP edge (new)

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
    - If none of them is sent, TCP listeners work with Rex.app.
    - If one is sent, Prexy answers Rex.app with 403 on a TCP listener, and
      only Unix sockets work. Record which header. Prexy's log names it
      too, in a `refused a request` line with `status=403`.
19. **TCP listener.** Add a second upstream for the sandbox with
    `listen = "127.0.0.1:47312"` and add it to Rex.app as
    `http://127.0.0.1:47312`. Prexy logs the warning
    `a TCP listener accepts every local user and process` at startup. Does
    Rex.app connect? This confirms step 18. Remove the upstream afterwards.

## Stopping and restarting (new)

20. **Restart with Rex.app connected.** Run `prexy start` (or stop and start
    `prexy run`). Prexy drops its connections without a close frame. Rex.app
    should show the host as disconnected, reconnect by itself once Prexy is
    back, and resume the same client: `rex clients` on the sandbox shows the
    same ID, and running programs are untouched.
21. **Stop.** After `prexy stop`, Prexy's log has no
    `connections were still open when Prexy stopped` line.

## Other hosts (new)

Add a second proxied host, `other`, with `permissions = ["session.select"]`.

22. **Another proxied host's session.** On the sandbox,
    `rex -C APP do session.select session_id=<a session on other>` is
    refused, with "that session is not a session of host "sandbox"".
23. **A host that is off.** Stop `other`'s Rex server, or make it
    unreachable. Repeat step 3. It still succeeds: one host being off does
    not hold up the others.
24. **`may_be_offline` in an old configuration.** Add `may_be_offline = true`
    to an upstream and run `prexy setup`. It stops with an error that says
    the key is no longer used.

## Limits (new)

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

## Installation (new)

27. **Homebrew.** On a Mac: `brew install codetales/tap/prexy`, write the
    configuration, and run `prexy setup`. The `program:` line it prints
    should be the path through `opt` (`…/opt/prexy/bin/prexy`), not through
    `Cellar`. `prexy status` says `running`.
28. **Upgrade.** After `brew upgrade prexy`, run `prexy start`. `prexy status`
    says `running`, and the `listening` lines in the log are new. Rex.app
    reconnects as in step 20.

## Needs a misbehaving server (new)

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

## Time limits, decision limit and tunnels (new)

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
36. **Decision limit.** On the sandbox, run step 3's command 40 times in a
    loop. The first 32 are performed. The rest are refused with "asked for
    too many actions in a short time" until a second has passed for each.
    Does ordinary use ever get near that?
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
