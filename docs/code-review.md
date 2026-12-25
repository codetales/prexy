# Prexy code review

Reviewed revision `aa444db` against the [MVP threat model](threat-review.md), which treats the upstream Rex server and its processes as hostile.

**Keep the current architecture.** Before expanding permissions, ensure that Rex.app receives exactly the actions prexy authorizes, restrict where the proxy can connect, and bound the local resources a remote host can consume.

## Assessment

| Area | Rating | Main observation |
| --- | --- | --- |
| Security | 6/10 | Explicit allowlists provide a good foundation. Several checks still depend on upstream cooperation. |
| Maintainability | 8/10 | The policy table and Inspector interface make decisions easy to test. The relay has too many responsibilities. |
| Organization | 9/10 | Clear package boundaries and only two direct dependencies. |
| Testing | 8/10 | Strong integration coverage across transports. Malformed messages and resource limits need more coverage. |
| Documentation | 9/10 | The threat review distinguishes accepted risks from observed client behavior. |

Priorities reflect potential impact under the threat model. The review identified risks through code inspection. It did not demonstrate an end-to-end compromise of Rex.app.

## High-priority security findings

### 1. The client may interpret an authorized message differently

[Event classification](../internal/proxy/events.go#L76) · [Queued actions](../internal/proxy/relay.go#L379) · [Direct actions](../internal/proxy/relay.go#L423)

Prexy decodes selected fields into Go structs, then forwards the original nested JSON for allowed events and queued actions. Go accepts case-insensitive struct field matches and duplicate keys. A client with different parsing rules could act on a different value from the one prexy checked. Rex.app's behavior on ambiguous input remains unverified.

Reject duplicate keys recursively and require exact names for security-sensitive fields. Rebuild approved actions from the validated values. Add regression tests for duplicate keys and case variants at each nesting level, covering direct and queued actions.

### 2. Control connections follow upstream redirects

[WebSocket dialing](../internal/rex/dial.go#L67)

The HTTP client supplies a transport without a redirect policy. For network endpoints, a redirect can send a connection to a destination outside the configured upstream, including services reachable from the user's machine.

Reject redirects through the client's `CheckRedirect` callback. Test that a redirect fails the handshake and no request reaches the second destination.

### 3. Remote input can drive unbounded local work and memory use

| State | Exposure | Recommended control |
| --- | --- | --- |
| [Agent supervisor](../internal/proxy/agent.go#L155) | On agent-enabled hosts, each distinct valid session ID can start another local forwarding process. | Cap concurrent processes per host and globally. |
| [Session history](../internal/proxy/policy.go#L213) | Every observed session ID is retained and peer inventories are combined on each check. | Bound inventory size and refuse ambiguous decisions when the limit is reached. |
| [Dropped events](../internal/proxy/relay.go#L337) | Each dropped sequence number is retained for the connection's lifetime. | Compact sequence history where safe or close the connection at a defined limit. |
| [Tunnel ownership](../internal/proxy/agentblocks.go) | Client and block IDs persist for the proxy's lifetime. | Bound retained state and test reconnect behavior when entries expire. |
| [Pending requests](../internal/proxy/relay.go#L38) | Unanswered action and agent requests retain tracking entries. | Limit outstanding requests and reject late or unsolicited replies. |

Test sustained traffic, missing replies, and large session inventories. Reaching a limit must never turn an unverified action into an allowed one.

## Medium-priority security findings

### 4. TCP listeners serve upstream content under a local browser origin

[HTTP routing](../internal/proxy/proxy.go#L155) · [WebSocket acceptance](../internal/proxy/proxy.go#L199)

Browser navigation can omit the Origin header. The proxy can therefore serve upstream-controlled HTML from paths such as `/llms.html` under its own loopback origin. The WebSocket library accepts matching origins. Unix sockets avoid this browser exposure.

Remove unnecessary routes, serve documentation as plain text, and restrict active content and MIME sniffing. If native clients omit Origin, reject Origin-bearing control requests before dialing upstream. Test browser navigation and same-origin WebSocket requests.

### 5. Peer lookup failures leave ownership checks incomplete

[Cross-host session checks](../internal/proxy/policy.go#L213)

When a peer lookup fails, prexy relies on previously observed IDs. A peer that has never responded contributes no IDs. Newly created sessions can also be absent. If another upstream knows an unseen ID and claims it, the ownership check can miss the conflict. The outcome also depends on Rex.app's routing behavior.

Distinguish an unavailable peer from a successful empty inventory. Define when inventory is sufficiently current to authorize navigation. Test startup with an unreachable peer and stale inventories. Document the availability cost of refusing navigation during outages.

### 6. The relay does not verify the negotiated protocol revision

[Outgoing hello](../internal/proxy/relay.go#L155) · [Incoming messages](../internal/proxy/relay.go#L263)

Prexy caps the requested revision, but the relay accepts events and responses before a valid welcome and does not verify the negotiated revision. Check the welcome against supported revisions before forwarding any messages. Cover missing, repeated, and incompatible welcomes in tests.

### 7. Loopback TCP provides no local client authentication

[Listener checks](../internal/proxy/proxy.go#L163) · [Unix socket permissions](../internal/proxy/listen.go#L15)

Other local users and processes can reach a loopback listener. This fits the trusted-Mac assumption but matters on shared machines. Prefer private Unix sockets in examples and document the additional trust required for TCP.

## Maintainability and organization

- **Fix shutdown semantics.** [Proxy.Run](../internal/proxy/proxy.go#L76) calls HTTP server Close, which leaves hijacked WebSocket connections open. The [relay](../internal/proxy/proxy.go#L225) also detaches from request cancellation. Track active relays or propagate a proxy lifecycle context. Test that stopping the proxy closes both ends while the process stays alive.
- **Require explicit permission.** An empty [Verdict](../internal/proxy/policy.go#L23) currently allows an action. Make its zero value deny and test that only explicit approval permits forwarding.
- **Handle decoding errors consistently.** Centralize validation for security-sensitive messages. In the [agent watcher](../internal/proxy/agent.go#L99), validate the entire session snapshot before reconciling processes. A malformed snapshot should trigger recovery instead of looking like an empty inventory.
- **Simplify the relay.** Split [relay.go](../internal/proxy/relay.go) by responsibility within the existing package. Keep connection lifecycle separate from handshake validation, request tracking, response filtering, sequence translation, and tunnel checks. Use early returns in [session selection validation](../internal/proxy/policy.go#L150).
- **Preserve package boundaries.** Keep CLI wiring in cmd/prexy, configuration in internal/config, transport in internal/rex, policy in internal/proxy, and launchd integration in internal/service.
- **Document future changes.** Add a security reporting guide and a protocol-upgrade checklist. Version protocol fixtures and record the authorization invariants required for new permissions.

## Verification and next steps

The original Linux review passed `go test -race ./...` and `go vet ./...`. Integration tests passed for TCP, Unix socket, and command upstreams. Live adversarial testing against Rex.app and macOS launchd validation were outside the review.

Start with regression tests for findings 1–3. Then cover browser access, unavailable peers, protocol negotiation, and shutdown. Add Go fuzz tests for event classification and action filtering. Run tests, race detection, vetting, and dependency vulnerability checks in CI.

Keep the [manual checklist](manual-checklist.md) for behavior that requires Rex.app. The existing [threat review](threat-review.md) also records accepted risks, including clipboard writes, raw terminal output, and persistent SSH agent exposure.
