# Rex Authorization Proxy

## Goal

Build a lightweight Go proxy that provides granular remote-control permissions for the native Rex client. Agents running on remote servers or in Docker sandboxes should be able to request permitted client actions using existing Rex commands and tooling, without modification.

## Requirements

- Run on the client machine, outside the untrusted sandbox.
- Preserve native Rex compatibility, including session management, keybindings, terminal streams and reconnections.
- Support multiple upstream Rex servers with independent permission settings.
- Deny remote client actions by default. Enforce permissions in the proxy, not just through advertised capabilities.
- Keep latency and resource overhead negligible. Forward ordinary traffic without unnecessary parsing or buffering.
- Log denied actions and return protocol-compatible refusal responses.
- Keep the implementation small; avoid a generic policy engine or custom UI.

## Phase 1: Session selection

- Proxy Rex's HTTP and WebSocket connections, including `/api/control` and `/api/data`.
- Allow only `session.select`, scoped to sessions belonging to the requesting server.
- Validate action arguments and reject attempts to target other servers.
- Preserve the advertised action registry to avoid breaking native keybindings.
- Inspect all server-to-client action execution paths, including direct requests, cross-server calls and actions embedded in RPC responses. Fail closed for unrecognized client-execution mechanisms.
- Preserve protocol sequencing, request/reply correlation and connection lifecycle semantics.
- Add integration tests with a real Rex server and the native client, covering allowed actions, refusals, bypass attempts, host isolation and reconnection.

## Phase 2: Granular permissions

Structure the authorization layer so additional permissions can be enabled independently per server, following Rex Rune's permission model:

- **Navigation:** session and tab selection, pane focus.
- **View changes:** pane zoom, scrolling, sidebar visibility.
- **Tab state:** notification muting.
- **URL opening:** validated HTTP/HTTPS URLs.

Keep additional permissions disabled until explicitly enabled. Preserve host isolation and investigate a typing/activity guard to prevent disruptive remote navigation. The proxy may not have access to all native client UI state.

## References

Use [Rex Rune](https://github.com/shuv1337/rex-rune) as a reference for authorization, argument validation, refusal handling and acceptance tests. Verify protocol details against the target Rex server's `/llms.txt` and pin the supported protocol revision.

Treat the remote server as untrusted. Review other server-controlled client behaviors, including terminal escape sequences, before treating the proxy as a complete security boundary.
