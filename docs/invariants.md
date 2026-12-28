# Authorization invariants

These are the rules the code keeps. Any new permission, and any change to
the relay, has to keep them. Each names where it lives. The
[security model](security.md) describes the same behaviour for users, and
[Limits](limits.md) has the numbers behind the bounds named here.

## Deciding

1. **Default deny.** An action that is not in the `actions` table in
   `internal/proxy/policy.go` is never performed for any upstream. An action in
   the table is performed only for an upstream with the corresponding grant in
   `permissions`. Unknown permission names in the configuration are an error.
2. **The zero `Verdict` denies.** Only `allow` makes a verdict that permits.
   A check that returns neither an allowance nor a reason is turned into an
   `internal` refusal by `Decide`.
3. **One decision point for every path.** Direct requests
   (`client_perform_requested`) and queued actions (`client_actions`) go
   through the same `Authorizer.Decide`. A new way for a server to make the
   client act must go through it too, or be dropped.
4. **Arguments are an exact shape.** A check reads its arguments with
   `strictObject`: a JSON object with only the keys the action defines, each
   at most once. IDs must pass `checkID`: the right kind prefix, then ASCII
   letters, digits and hyphens, at most 128 bytes in all.
5. **Limits never turn into allows.** A timeout, a full table, a list that is
   too long or a query that fails ends in a refusal, a drop or a closed
   connection.
6. **A decision that ran out of time is a refusal.** `Decide` bounds every
   decision (`decideTimeout`) and checks the time after the last lookup: when
   it is up, the verdict is a refusal, whatever the lookups returned. A
   lookup that was cut short can look like an empty answer. A new check
   must make its lookups with the context `Decide` gives it.
7. **A server's time is bounded.** The requester has a shorter bound
   (`ownTimeout`) to list its sessions. Prexy never waits for a server to
   finish closing one of Prexy's own connections.
8. **Decisions are rationed.** Session selection and URL opens draw from the
   same per-upstream budget (`decideBurst`, `decideEvery`). Direct and
   queued opens spend one decision each, with or without session or block
   metadata. Prexy refuses requests past the budget and drops queued
   actions past `maxQueuedActions` in one `client.action` result. Each
   decision that needs a lookup queries the server again.

## Reading and rebuilding

9. **Strict reading.** Every control message from a server is read with
   `decodeMessage` (`strictjson.go`): the same key twice in any object, at
   any depth, or a key that differs only in case from a field Prexy reads,
   is an error. The answers to Prexy's own queries, and what the SSH agent
   watcher reads, are held to the same rule.
10. **The client only receives messages Prexy built.** The envelope is rebuilt
    from `type`, `id`, `seq`, `payload` and `error`. The welcome is rebuilt
    from an allow list of revision-31 fields. An allowed direct action is
    rebuilt with `Verdict.Args`, which the check encoded from the values it
    validated, never with the server's bytes. A `client.action` result is
    rebuilt with only the allowed queued actions, each as `action` and the
    checked `args`. Payloads Prexy has no rule about (an allowed event, the
    result of an ordinary request) pass as the server's JSON after the check
    in invariant 9.
11. **A new permission's check returns the arguments to deliver.** It must
    build them from parsed values with `allow(...)`. It must not pass through
    an argument it did not validate.
12. **Unknown types are dropped.** Message types, event types, session-event
    types and block-event types that are not on the allow lists in
    `events.go` don't reach the client. A dropped request to the client is
    answered with `client.reply`, so that the requester doesn't wait.
13. **Nothing before the welcome.** The server's first message must be a
    valid `welcome` with protocol `rex.control.v1` and `api_revision` 31, and
    it must be the only one. Until then nothing is forwarded. Prexy's own
    connections (the inspector that lists sessions, the SSH agent watcher)
    require revision 31 as well.

## Isolation between servers

14. **A session is one the requester lists.** A session ID that an action
    names, in its arguments or its envelope, must be in the requesting
    server's session list as fetched for this decision. Windows and blocks
    must be in that session, as the requesting server reports it now.
15. **The other servers are not asked.** Whether another configured server
    has a session of the same ID is not checked, so a server that is off holds
    nothing up. See [Known gaps](security.md#known-gaps) for what this leaves open.
16. **Cross-server calls stay off.** `client_call_requested` is always
    refused, and `servers`/`server` are removed from the client's
    `client.action`.
17. **Tunnels are per client.** A tunnel's `connection_requested` passes only
    for an SSH agent tunnel that this client created through Prexy or took
    over, addressed to this client, on an upstream with `ssh-agent`. A client
    takes a tunnel over only by claiming it by name with
    `session.own_block` on the same connection; `block_owner_changed` alone
    grants nothing. A block that `session.new_block` created as something
    else is never recorded as an agent tunnel, and the other way round.
    Client and block IDs are the server's: see [Known gaps](security.md#known-gaps).

## Requests, responses and sequence

18. **Responses answer waiting requests.** Prexy records every request it
    passes on, with what its response needs (`requests.go`). A response to
    anything else is dropped. A request that can't be recorded isn't passed
    on. That is what guarantees that every `client.action` result is
    filtered.
19. **The client's event numbering has no gaps and no jumps.** Prexy numbers
    delivered events itself. A translated response `seq` may be too low once
    more runs of dropped events have passed than Prexy remembers, never
    too high.

## Evidence

20. **Decisions are logged.** Refusals and allowed actions are logged with
    the upstream, action, requester and reason. The lines one server can cause
    are rate-limited, with separate budgets for refusals and for allowed
    actions, and a count of the lines left out. Every log line whose
    frequency a server decides goes
    through a limiter (`warn` and `note` in `relay.go`), or carries a
    comment that says what bounds it. URL policy decisions log the action
    and outcome without recording the URL argument.
21. **A change to what Prexy lets through needs a test that shows the
    refusal**, for the direct and the queued path, with a repeated key and a
    case variant. Add seeds to the fuzz targets in
    `internal/proxy/fuzz_test.go`.

