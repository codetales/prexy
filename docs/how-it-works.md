# How Prexy works

Prexy pins the control protocol to Rex API revision 31. It lowers the client's
`hello` to 31, and the server translates every message to that revision.
Nothing from the server reaches Rex.app until the server has sent a valid
`welcome` at revision 31.

The client never receives a control message as the server wrote it. Prexy
reads each one strictly and builds the message it sends: the envelope from
the fields it knows, and everything it bases a decision on from the values it
checked. Strictly means: a message with the same key twice in any object, at
any depth, or with a key that differs only in case from a field Prexy reads,
is not accepted. Prexy and Rex.app therefore can't understand one message in
two ways. Payloads Prexy has no rule about, such as an allowed event or the
result of an ordinary request, pass as the server's JSON once the message
has passed that check.

| Path | What Prexy does |
| --- | --- |
| `welcome` | Must be the server's first message, with protocol `rex.control.v1` and `api_revision` 31. Rebuilt from the revision-31 fields. `carriers` and `features` are removed, so the client can't open a direct QUIC connection that skips Prexy, and so are fields Prexy doesn't know. |
| `client_perform_requested` (`rex do`, `rex open`, `client.perform`) | Checked against the host's permissions. An allowed request is rebuilt with the arguments Prexy checked. A refused one is answered with `client.reply` and never reaches Rex.app. |
| `client_actions` in `client.action` results (`rex.client.queue`) | Checked against the same permissions. The result is rebuilt with only the allowed entries. Only the first 16 entries are checked; the rest are removed. |
| `client_call_requested` (cross-server calls) | Always refused, and Prexy removes `servers`/`server` from outgoing `client.action`. |
| Tunnel `connection_requested` (`rex forward -R`, ssh-agent forwarding) | Dropped, except for SSH agent tunnels on hosts with the `ssh-agent` permission. See [SSH agent forwarding](configuration.md#ssh-agent-forwarding). |
| Unknown message, event, session-event or block-event types | Dropped and logged (fail closed). |
| Events on Prexy's allow lists | Delivered with their payload unchanged, in a rebuilt envelope. Event `seq` is renumbered, so dropped events leave no gap. |
| Responses | Delivered only to a request the client is waiting on, and only once. Request ids get a prefix on the way to the server, so Prexy's own replies can't collide with the client's ids. |
| `/api/control` | Passed on only as a WebSocket handshake that offers `rex.control.v1`. Any other request gets 426 or 400, and the server is not contacted. |
| `/api/data` (terminal and byte streams) | Relayed as raw bytes, unparsed. |
| `/api/help`, `/llms.txt` | Relayed without the server's headers, with a content type Prexy sets. Every other path, `/llms.html` included, returns 404. |

Malformed traffic is handled so that nobody waits on it:

- A request to the client that Prexy can't read unambiguously is refused with
  `client.reply` and the code `bad_request`.
- A response Prexy can't read is replaced by an error response of Prexy's own
  (`internal`, status 502).
- Any other unreadable message is dropped.
- A missing, malformed or repeated `welcome`, an event `seq` that doesn't
  rise, or a request id the client reuses while it is still waiting closes
  the connection with status 1002. A `welcome` at another revision closes it
  with 1008, and so does a client `hello` that needs a revision newer than
  31.

### Refusals

Refusals use the error codes of Rex's `client.reply`:

- `refused` for actions the host isn't permitted, for sessions that aren't
  the host's, and when the host asks for more actions than Prexy decides on
  in a short time.
- `bad_request` for malformed arguments to a permitted action.
- `not_found` for a window outside the session.
- `internal` when Prexy could not ask the host itself for its sessions,
  windows or blocks, or ran out of time deciding.

Every message ends with "nothing was done." Refusals are logged with the
host, action, requester and reason. The log lines a host can cause are
limited, see [Limits](limits.md); a line that follows a gap says how many were
left out (`lines_left_out=N`).

A request that Prexy refuses at its HTTP edge, before there is a control
connection, is logged as `refused a request` with the status and the reason:
a `Host` that isn't loopback or a browser header on a TCP listener (403), a
path Prexy doesn't relay (404), a method other than GET or HEAD (405), or a
request to `/api/control` that isn't a control handshake (426 or 400).

### What `session.select` requires

Before allowing `session.select`, Prexy checks the request over short
connections of its own to the requesting server:

- The arguments are `session_id` and, optionally, `window_id`, and nothing
  else.
- The session must be in the requesting server's `session.list` now.
- A `window_id` must be one of the session's windows.
- The envelope's `session_id` and `block_id` must belong to that server too.

The list is the server's own word. Prexy does not ask the other configured
servers whether a session is theirs, so a server that is off holds nothing
up. A server that lists another server's session ID as its own passes this
check; [Security](security.md#known-gaps) says what that rests on.

A decision has 5 seconds. The server has 2 of them to list its sessions; the
rest is for the session's windows and blocks. A decision that is not made
within the 5 seconds is refused, whatever Prexy had found by then.

A host gets 32 decisions at once and one more every second. Past that Prexy
refuses without asking the server. Every decision that is made asks the
server anew; nothing is cached to save queries.

See [docs/security.md](security.md) for what Prexy does and doesn't
protect against.
