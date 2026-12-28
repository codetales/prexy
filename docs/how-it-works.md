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
| Tunnels into your Mac (`rex forward -R`, SSH agent forwarding) | Dropped, except SSH agent tunnels on hosts with the `ssh-agent` permission. See [SSH agent forwarding](configuration.md#ssh-agent-forwarding). |
| Events and answers to Rex.app's own requests | Known types pass with their content unchanged. Unknown types are dropped and logged. |
| Other HTTP paths | `/api/help` and `/llms.txt` are relayed as inert text. Every other path returns 404. |

[Security](security.md#handled-by-prexy) lists every mechanism Prexy
handles, with the risk behind each.

## How messages are read

Prexy sanitizes every control message before it passes it on. It rebuilds
the message from the fields it knows, and it rejects a message that has a
key twice or a key in mixed case, so that Prexy and Rex.app can't read one
message in two ways.

A message Prexy can't read never leaves anyone waiting:

- a request to Rex.app is refused with `bad_request`;
- an answer to Rex.app is replaced by an error of Prexy's own;
- anything else is dropped;
- a server that breaks the protocol's opening or its ordering is
  disconnected.

## Refusals

Refusals use the error codes of Rex's `client.reply`:

- `refused`: the host lacks the permission, the session isn't its own, or
  it asks too often.
- `bad_request`: the arguments are malformed.
- `not_found`: the window isn't in the session.
- `internal`: Prexy couldn't check with the host in time.

Every message ends with "nothing was done." Refusals are logged with the
host, action, requester and reason. The log lines a host can cause are
limited, see [Limits](limits.md); a line that follows a gap says how many were
left out (`lines_left_out=N`).

Prexy also refuses HTTP requests it doesn't relay, such as one that comes
from a browser or names an unknown path. The log has a `refused a request`
line for each, with the status and the reason.

## What `session.select` requires

Before allowing a `session.select`, Prexy asks the requesting server for its
sessions and checks that:

- the arguments are a `session_id` and, optionally, a `window_id`;
- the session is in that server's list;
- the window, if given, is one of the session's windows.

Prexy trusts the list the server reports, and does not ask the other servers
whether a session is theirs. [Security](security.md#known-gaps) says what
that leaves open, and [Limits](limits.md) how long a decision may take.

See [Security](security.md) for what Prexy does and doesn't protect against.
