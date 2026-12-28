# Limits

A hostile server decides how many messages, sessions and IDs prexy sees.
These bounds keep it from deciding how much memory, log space and how many
processes prexy uses. Reaching a limit never allows anything: the result is a
refusal, a drop or a closed connection.

| What | Limit | At the limit |
| --- | --- | --- |
| One control message, either direction | 4 MiB | The connection ends. |
| One message on a connection of prexy's own (its queries, the SSH agent session watch) | 1 MiB | The query fails, or the watch starts over. |
| Client requests waiting for the server's response, per connection | 1024 | prexy answers further requests itself with `conflict`, status 409. |
| prexy's own `client.reply` requests waiting for a response, per connection | 256 | The oldest is forgotten; its response is dropped. |
| Separate runs of dropped events remembered, per connection | 1024 | The older half is forgotten. The `seq` of a response that old may then be too low, never too high. |
| IDs in one answer to prexy's own queries (sessions, windows, blocks) | 1024 | The answer is refused whole. For sessions, the host counts as invalid: `session.select` is refused on it and on every other host. |
| Session IDs remembered per host | 4096 | IDs no longer listed are forgotten, and `session.select` is refused on the other hosts for the next hour. |
| How long a session ID is remembered after its host stops listing it | 1 hour | |
| Age of an unreachable host's last session list | 2 minutes | Older: `session.select` is refused on the other hosts, unless the host has `may_be_offline`. |
| Time for the requesting host to list its sessions | 2 seconds | The request is refused. |
| Time for another host to list its sessions | 2 seconds | Not connected in time: unreachable. Connected but no answer: invalid. Fewer than 2 seconds left of the authorization: invalid. |
| Time for one authorization, queries included | 5 seconds | The request is refused. |
| Authorizations that ask the hosts, per requesting host | 32 at once, then 1 per second | The request is refused, and no host is asked. |
| Queued actions checked in one `client.action` result | 16 | The rest are removed. |
| Log lines a host can cause about dropped or refused messages | 60 at once, then 1 per 10 seconds | Lines are left out and counted. Separate limits of the same size apply to lines about allowed actions, about SSH agent forwarders starting and exiting, and about HTTP requests that prexy refused or the host failed. |
| SSH agent forwarders | 32 per host | Further sessions wait; prexy retries every 5 seconds. |
| Time for the SSH agent session watch to connect and read the session list | 20 seconds | prexy tries again after a delay that grows from 2 seconds to a minute. |
| Sessions waiting for a forwarder, per host | 32 | The rest get no agent until prexy next reads the host's session list. |
| Forwarder process starts, per host | 32 at once, then 1 per second | Starts wait their turn. |
| SSH agent tunnels remembered per host | 256, and 4 clients per tunnel | The oldest is forgotten and its connection requests are dropped until its forwarder creates a new tunnel. |
| Other blocks created through prexy and remembered as not agent tunnels, per host | 1024 | The oldest is forgotten. |
| Blocks a connection claimed with `session.own_block`, remembered per connection | 64 | The oldest is forgotten; a tunnel among them can no longer be taken over on that connection. |
| Time for an `ssh`, `sbx` or `docker` host to name its socket | 10 seconds | The question is ended, connections that waited for it fail, and the next connection asks again. |
| The host's answer to that question | 64 KiB | The answer is refused whole. |
| Questions for the socket in flight, per host | 1 | Connections that need the answer wait for the same question. |
| Stopping | 5 seconds | prexy exits and logs that connections were still open. |

Two more behaviours follow from these:

- A session list or session event for SSH agent forwarding that is malformed,
  has an invalid or repeated ID, or lists more than 1024 sessions changes
  nothing. prexy drops that connection and reads the list again after a
  delay that grows from 2 seconds to a minute.
- A tunnel that prexy can't record fails the request that created it, so a
  client never takes a tunnel for created that prexy won't serve. The same
  goes for an answer that gives a new agent tunnel the ID of a block created
  as something else, or the other way round.
- A decision that runs out of time, or that the host has no decisions left
  for, is a refusal like any other. Neither is ever an allow.
