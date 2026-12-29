# Security model

Rex.app has one Remote Control switch for all your servers. Prexy lets
you decide which requests reach the app from each server. **A direct
connection bypasses Prexy.** If Remote Control is on, even one direct
connection gives that server full access to the app's client actions.

Even with no permissions, a remote program can send terminal output
that [changes your clipboard](#writing-to-your-clipboard).

## Using Prexy for untrusted servers

Take these steps before turning on Remote Control in Rex.app.

1. Disconnect from untrusted servers and remove their direct host entries.
2. Add each server back using its [Prexy listener](configuration.md#listeners).
   Choose a Unix socket in a directory only you can write to. Prexy creates
   the socket with mode `0600`. A loopback TCP listener lets **any local
   user** connect to the server through Prexy.
3. For SSH hosts, set `ForwardAgent no` in your SSH config. OpenSSH can
   forward your agent independently of Prexy.

For `ssh`, `sbx` and `docker` upstreams, keep Rex on its Unix socket.
Remove unnecessary network listeners and published ports. Turn Remote
Control off before connecting directly to an untrusted server.

## Threat model

Prexy trusts your Mac, your account and the Mac's local Rex server.
It treats each remote server as hostile. Anyone with access to the
remote Rex socket can request client actions. A compromised server can
also invent IDs, forge events, send malformed messages or stop responding.

## Handled by Prexy

Each server you configure (an *upstream*) starts with no permissions.
You can grant any combination of the three below.

| Permission | What it lets the server do |
| --- | --- |
| [`session.select`](#switching-sessions) | Switch Rex.app to a session or window the server lists as its own. |
| [`open`](#opening-urls) | Open URLs or files that match your rules. |
| [`ssh-agent`](#ssh-agent-forwarding) | Ask your forwarded SSH agent to sign requests. |

Prexy applies the same rules whether the server requests an action
directly or queues it in response to a key binding. It rebuilds allowed
actions from the arguments it checked. It refuses other requests and
removes disallowed actions from the queue.

No permission lets a server tell Rex.app to send keystrokes, change
settings or call another server on its behalf.

Prexy also blocks reverse forwards. It drops requests to connect to your
Mac unless they match a tracked SSH agent tunnel on an upstream with
`ssh-agent`. A listening port on the server alone doesn't mean the
forward works.

### How Prexy checks the connection

- **Protocol.** Prexy requires Rex API revision 31. It removes alternate
  transports and optional features from the server's welcome. It drops
  unknown control message and event types. In server messages it rejects
  duplicate JSON keys and checks the case of field names it reads.
- **Replies.** Prexy accepts one reply per pending request. It renumbers
  events after filtering and closes the connection if the server's event
  sequence stops increasing.
- **HTTP.** Prexy serves only `/api/control`, `/api/data`, `/api/help` and
  `/llms.txt`. It strips cookies and rejects redirects from the Rex server.
  This doesn't prevent a website from redirecting your browser.
- **Failures.** A failed lookup or timeout means the action is refused.
  If a listener fails, Prexy shuts down and closes all connections.

See [How Prexy works](how-it-works.md), [authorization invariants](invariants.md)
and [limits](limits.md) for the protocol checks and resource bounds.

## What you grant

### Switching sessions

With `session.select`, a server can switch Rex.app to a different
session while you're typing. Your next keystrokes could go to the wrong
terminal. Prexy [checks the session ID](how-it-works.md#what-sessionselect-requires)
against the list that server supplies. That leaves a [gap](#known-gaps)
if the server lies about what it owns.

### Opening URLs

An allowed URL can open without a click. Keep your [rules](open-permissions.md)
as narrow as possible.

- Prexy checks the initial URL. Query strings and fragments pass through.
  DNS and redirects can take the browser elsewhere. A wildcard origin
  also covers hosts on your private network.
- `file = true` lets the server ask Rex.app to download and open **any
  file**. Prexy validates the URL format. Rex.app and macOS decide how
  to handle the file.
- Prexy rewrites a recognized loopback URL to a live forward for that
  upstream or refuses it. Every local user can connect to a configured
  `local_forwards` port while the forward is up, even if nobody opens a URL.

### SSH agent forwarding

With [`ssh-agent`](configuration.md#ssh-agent-forwarding), Prexy forwards
your agent to existing and new sessions, up to 32 at a time per server.
While the forward is active, any process running as the remote Rex user
or root can ask your agent to sign, for example to log in as you. The
agent protocol doesn't expose the private keys.

Use a separate agent with just the keys that server needs. Consider
requiring confirmation for each use (`ssh-add -c`). A confirmation
prompt may not tell you which server asked.

Prexy strips the local agent path from tunnel requests. It tracks which
client created each tunnel. To take over a tunnel after reconnecting
with a new ID, a client must claim it by name. The server still
[assigns the IDs](#known-gaps).

## Traffic that still reaches Rex.app

Prexy relays the terminal stream byte for byte. Rex.app interprets
escape sequences for links, clipboard writes, notifications and window
titles. Prexy also passes through the contents of ordinary replies and
permitted events after structural checks. **A server can forge an
event even if you never clicked or copied anything.**

These observations are from Rex.app 1.0.0. Other versions and settings
may behave differently.

| What passes through | What happened in testing |
| --- | --- |
| Clipboard writes (OSC 52) and notifications (OSC 9/777) | A remote program changed the Mac clipboard. No notification appeared. |
| Link and selection events (`url_clicked`, `selection_copied`) | The effect of forged clicks wasn't tested. Check the app's **Links That Open Apps** setting. |
| Server key bindings (`client.keymap`) | Bindings can name client actions. Rex.app used the Mac's keymap and didn't run remote bindings. |
| Prompts (`client_prompt_requested`) | Rex.app answered without showing a dialog. If a client does show one, the answer goes back to the server. |
| Host lists (`hosts.list`, `hosts_changed`) | Rex.app read hosts from its home server. Treat entries supplied by a remote server as untrusted. |

## Known gaps

**Session ownership.** Prexy checks session, window and block IDs with
the requesting server alone. If that server learns a session ID from
another server, including your Mac, it can list that ID as its own
and pass the `session.select` check. We haven't verified whether Rex.app
would switch sessions in that case.

**Tunnel ownership.** Rex uses client IDs across reconnects. A server
with `ssh-agent` can give another connection the forwarder's ID, so
that connection may receive a tunnel request. The request contains no
local target. What happens depends on what the client knows about the
tunnel. Prexy can detect conflicting block IDs only for blocks it saw
created via `session.new_block` and still remembers.

**Remote sockets and SSH.** Unless you set `socket`, the remote `rex`
chooses the socket path for `ssh`, `sbx` and `docker` upstreams. Prexy
restricts the path syntax, but the server chooses the destination on its
machine. SSH connections can remain open for 10 minutes after their
last use, even after Prexy stops. Other processes running as you can
reuse them through `~/.prexy/ssh`.

**TCP listeners.** Prexy requires a loopback `Host` header and rejects
requests carrying `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`,
`Sec-Fetch-Dest` or `Sec-Fetch-User`. These checks don't authenticate local programs.
A browser that omits those headers can still read the help pages,
which Prexy serves as plain text or JSON.

**Resources and logs.** A server can trigger lookups and, for some
upstream types, start local helper processes. Many [limits](limits.md)
apply per upstream, so the total grows with your configuration. Some
sessions may have to wait for an agent forwarder. Prexy rate-limits
logs and reports how many lines it skipped. A missing log entry
doesn't prove a request never happened.

## Try it yourself

For the first two examples, use a **remote Rex server you trust**. Follow the
[setup precautions](#using-prexy-for-untrusted-servers), connect Rex.app
directly to that server and turn on Remote Control. To compare,
disconnect and reconnect through [Prexy](../README.md#quick-start).
Restore your Remote Control setting when you're done.

### Sending keystrokes to your Mac

In a **local Rex.app terminal**, run `uname -s` to check that you're on
the Mac (`Darwin`), then run `cat` and leave it waiting for input.

On the **remote Rex server**, find your Mac's client ID with
`rex client ls --short=false`. Substitute it below, then switch back
to the local terminal within five seconds.

```sh
APP='APP_CLIENT_ID'
sleep 5 && for key in h e l l o; do rex -C "$APP" do pane.send_key key="$key"; done
```

On a direct connection, look for `hello`. Rex.app sends each key to the
focused terminal. The server doesn't need the local session ID. Press
Control-C to stop `cat`.

Through Prexy, repeat with the new client ID. Prexy refuses each key
and nothing appears.

### Changing the startup command

**Note your original Startup Command in Rex.app Settings first.** The
setting can outlast the connection. With only your Mac connected, run
this on the **remote Rex server**.

```sh
rex do client.setting.terminal.shell.command value=/bin/bash
```

Open a **new local terminal** in Rex.app and run `ps -p $$ -o comm=`.
You should see `bash` even if you normally use `zsh`. Restore the original
setting. Through Prexy, the same request is refused and the setting
stays unchanged.

### Testing a reverse forward

Connect to the remote Rex server [through Prexy](../README.md#quick-start).
This example uses port 47321 on the server and 47322 on your Mac.
Check that both are free, then start a listener **on your Mac**.

```sh
nc -l 127.0.0.1 47322
```

In a second terminal **on your Mac**, run `rex hosts`. Replace
`HOST_LABEL` below with the label of the host that connects through
Prexy. Leave both commands running.

```sh
rex -S 'HOST_LABEL' forward new -R 127.0.0.1:47321:127.0.0.1:47322
```

On the **remote Rex server**, send a message to the forwarded port.

```sh
printf 'hello\n' | socat -T 2 - TCP:127.0.0.1:47321
```

The listener should receive nothing. Look for a `dropped event` line
containing `connection_requested` in `~/Library/Logs/prexy.log` on your
Mac. Stop both local commands with Control-C.

### Writing to your clipboard

**Save your clipboard contents first.** In a remote Rex.app terminal
connected through Prexy, type the following command. Before pressing
Return, copy the word `before` on your Mac.

```sh
printf '\033]52;c;aGVsbG8=\007'
```

Press Return, then paste into a blank TextEdit document. If you see
`hello`, the clipboard write went through. This can happen even with
no permissions.

[Report a vulnerability](../SECURITY.md)
