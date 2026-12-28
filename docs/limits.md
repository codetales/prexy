# Limits

A hostile server decides how many messages, sessions and IDs Prexy sees.
These bounds keep it from deciding how much memory, log space and how many
processes Prexy uses. Reaching a limit never allows anything: the result is a
refusal, a drop or a closed connection.

The limits are fixed in Prexy and can't be configured. Rex has its own
limits as well. Limits marked per upstream are not shared between
upstreams.

## Limits you may run into

| What | Limit | At the limit |
| --- | --- | --- |
| Time for the requesting server to list its sessions | 2 seconds | The request is refused. |
| Time for one authorization, queries included | 5 seconds | The request is refused. |
| Authorizations for session selection and URL opens, per upstream | Shared burst of 32, replenished at 1 per second | A direct request is refused without querying the server. A queued action is removed. |
| SSH agent forwarders | 32 per upstream | Further sessions wait; Prexy retries every 5 seconds. |
| Local URL forwarders | One per port in an upstream's `local_forwards` list | Prexy restarts an exited forwarder after a delay that grows from 2 seconds to a minute. Opens that require that forward are refused until it is ready. |
| Log lines a server can cause about dropped or refused messages | 60 at once, then 1 per 10 seconds | Lines are left out and counted. Separate limits of the same size apply to lines about allowed actions, about SSH agent forwarders starting and exiting, and about HTTP requests that Prexy refused or the server failed. |
| Time for the server behind an `ssh`, `sbx` or `docker` upstream to name its socket | 10 seconds | The question is ended, connections that waited for it fail, and the next connection asks again. |
| Stopping | 5 seconds | Prexy exits and logs that connections were still open. |

## All other limits

| What | Limit | At the limit |
| --- | --- | --- |
| One control message, either direction | 4 MiB | The connection ends. |
| One message on a connection of Prexy's own (its queries, the SSH agent session watch) | 1 MiB | The query fails, or the watch starts over. |
| Client requests waiting for the server's response, per connection | 1024 | Prexy answers further requests itself with `conflict`, status 409. |
| Prexy's own `client.reply` requests waiting for a response, per connection | 256 | The oldest is forgotten; its response is dropped. |
| Separate runs of dropped events remembered, per connection | 1024 | The older half is forgotten. The `seq` of a response that old may then be too low, never too high. |
| IDs in one answer to Prexy's own queries (sessions, windows, blocks) | 1024 | The answer and the action that needed it are refused. |
| Queued actions checked in one `client.action` result | 16 | The rest are removed. |
| Time for the SSH agent session watch to connect and read the session list | 20 seconds | Prexy tries again after a delay that grows from 2 seconds to a minute. |
| Sessions waiting for a forwarder, per upstream | 32 | The rest get no agent until Prexy next reads the server's session list. |
| SSH agent forwarder process starts, per upstream | 32 at once, then 1 per second | Starts wait their turn. |
| SSH agent tunnels remembered per upstream | 256, and 4 clients per tunnel | The oldest is forgotten and its connection requests are dropped until its forwarder creates a new tunnel. |
| Other blocks created through Prexy and remembered as not agent tunnels, per upstream | 1024 | The oldest is forgotten. |
| Blocks a connection claimed with `session.own_block`, remembered per connection | 64 | The oldest is forgotten; a tunnel among them can no longer be taken over on that connection. |
| A server's answer that names its socket | 64 KiB | The answer is refused whole. |
| Questions for the socket in flight, per upstream | 1 | Connections that need the answer wait for the same question. |

## Related cases

- A session list or session event for SSH agent forwarding that is malformed,
  has an invalid or repeated ID, or lists more than 1024 sessions changes
  nothing. Prexy drops that connection and reads the list again after a
  delay that grows from 2 seconds to a minute.
- When Prexy can't record a new tunnel, it fails the request that created
  it. A client is never told that a tunnel exists when Prexy won't serve
  it. The same goes for an answer that gives a new agent tunnel the ID of
  a block created as something else, or the other way round.
- A decision that runs out of time, or that the upstream has no decisions left
  for, is a refusal like any other. Neither is ever an allow.
