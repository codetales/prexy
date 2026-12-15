# Manual checklist with Rex.app

The automated tests use a Go stand-in for Rex.app. Run this list once with the
real app, and again after upgrading Rex. Run prexy with `-v` and keep its log
open.

Setup: one disposable remote server (call it `sandbox`) behind prexy, with
`permissions = ["session.select"]`, added to Rex.app as
`http://127.0.0.1:<port>`. Rex.app's Remote Control should be **on**. In a
terminal on the sandbox, `rex clients` shows Rex.app's client ID; use it as
`APP` below.

## Basic compatibility

1. **Connecting.** Rex.app connects through prexy. Sessions, tabs, panes,
   typing, scrolling, copy and paste, and resizing all work as they do
   directly, and keybindings behave normally.
2. **Reconnecting.** Sleep the Mac or cut the network for under 60 s. Rex.app
   resumes the same client: `rex clients` on the sandbox shows the same ID.

## Allowed action

3. **Selecting a session.** `rex -C APP do session.select session_id=<a sandbox session>`
   switches Rex.app to that session. Record whether Rex.app knew which server
   the session belonged to.

## Refusals

4. **Wording.** `rex -C APP do client.url.open url=https://example.com` prints
   `Error: prexy does not permit host "sandbox" …`. prexy logs
   `refused client action`. Nothing opens.
5. **Rex.app's own refusal text.** Turn Remote Control **off** and repeat
   step 3. prexy allows the request, so the refusal printed comes from Rex.app
   itself. Record its text and code. Turn Remote Control back on.
6. **Other host's session.** `rex -C APP do session.select session_id=<a session on your Mac or another host>`
   is refused.

## Things Rex.app is believed to allow with Remote Control off

Record each result in `docs/threat-review.md`.

7. **Server keybindings.** Add `rex.bind("ctrl+shift+u", "client.url.open", { url = "https://example.com" })`
   to the sandbox's `init.lua` and run `rex server reload`. Does pressing the
   key with Remote Control off open the URL? Does it with it on?
8. **Queued actions.** Add an action that calls
   `rex.client.queue("client.url.open", { url = "https://example.com" })` and
   bind it to a key. Pressing the key opens nothing, and prexy logs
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
14. **Reverse forwards.** `rex forward -R` from the sandbox fails, and prexy
    logs `dropped event … connection_requested`.
15. **Unexpected traffic.** Scan prexy's log for `dropped unknown message` or
    `dropped event` lines you didn't cause. They point to protocol traffic the
    allow lists don't know about.
