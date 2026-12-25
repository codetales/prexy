# How prexy works

prexy pins the control protocol to Rex API revision 31. It lowers the client's
`hello` to 31, and the server translates every message to that revision.
Nothing from the server reaches Rex.app until the server has sent a valid
`welcome` at revision 31.

The client never receives a control message as the server wrote it. prexy
reads each one strictly and builds the message it sends: the envelope from
the fields it knows, and everything it bases a decision on from the values it
checked. Strictly means: a message with the same key twice in any object, at
any depth, or with a key that differs only in case from a field prexy reads,
is not accepted. prexy and Rex.app therefore can't understand one message in
two ways. Payloads prexy has no rule about, such as an allowed event or the
result of an ordinary request, pass as the server's JSON once the message
has passed that check.

| Path | What prexy does |
| --- | --- |
| `welcome` | Must be the server's first message, with protocol `rex.control.v1` and `api_revision` 31. Rebuilt from the revision-31 fields. `carriers` and `features` are removed, so the client can't open a direct QUIC connection that skips prexy, and so are fields prexy doesn't know. |
| `client_perform_requested` (`rex do`, `rex open`, `client.perform`) | Checked against the host's permissions. An allowed request is rebuilt with the arguments prexy checked. A refused one is answered with `client.reply` and never reaches Rex.app. |
| `client_actions` in `client.action` results (`rex.client.queue`) | Checked against the same permissions. The result is rebuilt with only the allowed entries. Only the first 16 entries are checked; the rest are removed. |
| `client_call_requested` (cross-server calls) | Always refused, and prexy removes `servers`/`server` from outgoing `client.action`. |
| Tunnel `connection_requested` (`rex forward -R`, ssh-agent forwarding) | Dropped, except for SSH agent tunnels on hosts with the `ssh-agent` permission. See [SSH agent forwarding](configuration.md#ssh-agent-forwarding). |
| Unknown message, event, session-event or block-event types | Dropped and logged (fail closed). |
| Events on prexy's allow lists | Delivered with their payload unchanged, in a rebuilt envelope. Event `seq` is renumbered, so dropped events leave no gap. |
| Responses | Delivered only to a request the client is waiting on, and only once. Request ids get a prefix on the way to the server, so prexy's own replies can't collide with the client's ids. |
| `/api/control` | Passed on only as a WebSocket handshake that offers `rex.control.v1`. Any other request gets 426 or 400, and the server is not contacted. |
| `/api/data` (terminal and byte streams) | Relayed as raw bytes, unparsed. |
| `/api/help`, `/llms.txt` | Relayed without the server's headers, with a content type prexy sets. Every other path, `/llms.html` included, returns 404. |

Malformed traffic is handled so that nobody waits on it:

- A request to the client that prexy can't read unambiguously is refused with
  `client.reply` and the code `bad_request`.
- A response prexy can't read is replaced by an error response of prexy's own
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
  the host's, when prexy can't tell whose a session is, and when the host
  asks for more actions than prexy decides on in a short time.
- `bad_request` for malformed arguments to a permitted action.
- `not_found` for a window outside the session.
- `internal` when prexy could not ask the host itself for its sessions,
  windows or blocks, or ran out of time deciding.

Every message ends with "nothing was done." Refusals are logged with the
host, action, requester and reason. The log lines a host can cause are
limited, see [Limits](limits.md); a line that follows a gap says how many were
left out (`lines_left_out=N`).

A request that prexy refuses at its HTTP edge, before there is a control
connection, is logged as `refused a request` with the status and the reason:
a `Host` that isn't loopback or a browser header on a TCP listener (403), a
path prexy doesn't relay (404), a method other than GET or HEAD (405), or a
request to `/api/control` that isn't a control handshake (426 or 400).

### What `session.select` requires

Session IDs don't say which server they belong to, so before allowing
`session.select` prexy checks the request over short connections of its own:

- The arguments are `session_id` and, optionally, `window_id`, and nothing
  else.
- The session must be in the requesting server's `session.list` now.
- No other configured upstream may list the same session ID, now or within
  the hour after it first stopped listing it.
- prexy must know every other upstream's sessions well enough to say so. If
  it doesn't, it refuses, and the message names the host in the way.
- A `window_id` must be one of the session's windows.
- The envelope's `session_id` and `block_id` must belong to that server too.

How well prexy knows another upstream's sessions is one of four states:

| State | Meaning | Decision |
| --- | --- | --- |
| live | The upstream listed its sessions for this decision. | Used. |
| cached | It can't be reached now, and listed its sessions earlier. | Used if the list is at most 2 minutes old. Refused if older. |
| unknown | It can't be reached and hasn't listed its sessions since prexy started. | Refused. |
| invalid | It was reached, but gave no usable list: malformed, more than 1024 sessions, or no answer in time. Or it was not reached, and the decision had less than 2 seconds left for it. | Always refused. |

A decision has 5 seconds, and the servers share them by rule. The requesting
server has 2 seconds to list its sessions. Every other upstream then has 2
seconds of its own, and they are asked at the same time. What is left,
about a second, is for the session's windows and blocks. So a requester that
stalls can't use up the time prexy needs to ask the others: an upstream
counts as unreachable only if it had its full 2 seconds. A decision that is
not made within the 5 seconds is refused, whatever prexy had found by then.

A host gets 32 decisions at once and one more every second. Past that prexy
refuses without asking any server. Every decision that is made asks every
upstream anew; nothing is cached to save queries.

The cost is availability. prexy asks an upstream for its sessions only when a
decision needs them. So while one configured upstream can't be reached,
`session.select` is refused on every other host, except within 2 minutes of
that upstream's last listing. An upstream that has not answered since prexy
started blocks the others until it answers once.

For a host that is often off, set `may_be_offline = true` on it. While it
can't be reached, prexy then goes by its last list at any age, or by nothing
if there is none. The price: sessions that host created since its last
listing are unknown to prexy. `may_be_offline` never excuses the invalid
state.

Each decision's log line says how each other upstream was checked, such as
`peers="Devbox=live Lab=cached(41s)"`.

See [docs/security.md](security.md) for what prexy does and doesn't
protect against.
