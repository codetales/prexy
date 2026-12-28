# How Prexy works

Prexy is a proxy that sits between Rex.app and a Rex server. For each server
in its configuration it opens a listener on your Mac. You point Rex.app at
that listener instead of at the server, and Prexy opens the matching
connection to the server:

```
Rex.app  ──►  Prexy  ──►  Rex server
```

To Rex.app, the listener is the server. To the server, Prexy is the client.
Terminals, input and output pass through unchanged. What Prexy changes is
the control connection, over which a server can ask Rex.app to do things:

- A request from the server to act on your Mac is checked against that
  server's `permissions`. Without a matching permission it is refused, and
  Rex.app never sees it.
- Everything else the server sends is either on a list of message types
  Prexy knows to be harmless, and passes, or is dropped.

Each server has its own listener and its own permissions, so what one server
is granted says nothing about another.

## What happens to each kind of traffic

| Traffic | What Prexy does |
| --- | --- |
| Terminal input and output (`/api/data`) | Relayed as raw bytes, unparsed. |
| A request to perform a client action (`rex do`, `rex open`) | Checked against the host's permissions. An allowed request is rebuilt from the arguments Prexy checked. A refused one is answered by Prexy and never reaches Rex.app. |
| Client actions a server queues in its answer to a key binding | Checked against the same permissions; only the allowed ones stay. |
| Calls from one server to another through your client | Always refused. |
| Tunnels into your Mac (`rex forward new -R`, SSH agent forwarding) | Dropped, except SSH agent tunnels on hosts with the `ssh-agent` permission. See [SSH agent forwarding](configuration.md#ssh-agent-forwarding). |
| Ordinary events and answers to Rex.app's own requests | Allowed event payloads and ordinary results pass after validation, with rebuilt envelopes. Unknown events and unsolicited responses are dropped. |
| Other HTTP paths | `/api/help` is relayed as JSON and `/llms.txt` as plain text. Unserved paths return 404. |

[Security](security.md#handled-by-prexy) lists every mechanism Prexy
handles, with the risk behind each.

Running `rex open` on the server requests `client.url.open`. Prexy
checks the URL against the upstream's `permissions.open` policy.
Rex.app also lets you start downloads and uploads directly.
[Rex open permissions](open-permissions.md)

## How messages are read

Prexy requires both sides to support Rex API revision 31. It checks
messages from the server for duplicate JSON keys and for keys that differ
only in case from fields it reads. It rebuilds the message envelope from
known fields and re-encodes the checked arguments of allowed actions.

Prexy refuses an unreadable client action with `bad_request` when it can
identify the call. It replaces a malformed response to a known request
with an error and drops other unreadable messages. A server that breaks
the control handshake or event ordering is disconnected.

## Refusals

Refusals use the error codes of Rex's `client.reply`:

- `refused`: the host lacks the permission, the session isn't its own, or
  it asks too often.
- `bad_request`: the arguments are malformed.
- `not_found`: the window isn't in the session.
- `internal`: a lookup failed or the authorization timed out.

Refusals for direct client actions end with "nothing was done." Their
log entries identify the host, action, requester and reason. When the
rate limiter next allows a line, it reports how many were left out
(`lines_left_out=N`). See [Limits](limits.md).

Prexy also refuses HTTP requests it doesn't relay, such as one that comes
from a browser to a TCP listener or names an unknown path. Look for
`refused a request` in the log for the status and reason.

## What `session.select` requires

Before allowing a `session.select`, Prexy asks the requesting server for its
sessions and checks that:

- The arguments contain a `session_id` and can include a `window_id`.
- The requested session and any session in the request envelope appear
  in that server's list.
- The requested window, if given, belongs to the requested session.
- Any block in the request envelope belongs to the session in that envelope.

Prexy trusts the list the server reports, and does not ask the other servers
whether a session is theirs. [Security](security.md#known-gaps) says what
that leaves open, and [Limits](limits.md) how long a decision may take.

See [Security](security.md) for what Prexy does and doesn't protect against.
