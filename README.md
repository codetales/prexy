# Prexy

Prexy lets you turn on Rex.app's Remote Control without handing your Mac to
every server you connect to.

Remote Control lets a Rex server drive your client, so that a tool running
on the server can, for example, switch Rex.app to another session. But the
switch is global and all-or-nothing. Once it is on, any process on any
connected server can have Rex.app perform any of its actions on your Mac:
open URLs and files, add hosts, or change settings such as the command your
terminals start with.

Prexy sits between Rex.app and the servers you don't trust, such as agent
sandboxes and shared remote machines. Each server gets only what you grant
it, and every server starts with nothing.
[docs/security.md](docs/security.md) lists what a server can otherwise do,
and what Prexy does about it.

Nothing changes on the remote side. Tools and agents there keep using
`rex do`, `rex open` and the rest of Rex's tooling.

**Status: early release.** Prexy supports only a few
[permissions](#permissions) for now, and blocks everything else by default.

## Install

```sh
brew install codetales/tap/prexy
```

Or download an archive from
[Releases](https://github.com/codetales/prexy/releases), or run
`go install github.com/codetales/prexy/cmd/prexy@latest`.

## Quick start

1. Write `~/.config/prexy/config.toml`. One upstream is one untrusted server:

   ```toml
   [[upstream]]
   name = "Devbox"
   listen = "~/.prexy/devbox.sock"
   ssh = { host = "devbox" }
   permissions = ["session.select"]
   ```

   Install `socat` on the host. A server can also run in an sbx sandbox or
   a Docker container, or be reached with your own command or at a network
   address. [Configuration](docs/configuration.md) describes each.
2. Run `prexy setup`. It installs a LaunchAgent, starts Prexy and prints each
   listener's endpoint. On Linux, run `prexy run` instead.
3. In Rex.app, add a host whose endpoint is the socket's absolute path, such
   as `/Users/me/.prexy/devbox.sock`. Remove any host entry that reaches the
   same server directly.
4. Turn on Remote Control in Rex.app (Settings → Server → Client Info). The
   switch is global, so from then on reach every untrusted server through
   Prexy, never directly.

After changing the configuration or upgrading Prexy, run `prexy start`.
`prexy status` says whether the service is running and where its log is, in
case something doesn't connect.

If the server also listens on the network, anything that can reach that port
bypasses Prexy. Start its Rex server without `--extra-listen …` and
`--allow-anonymous`, and stop publishing its port.

## Permissions

A server may do nothing unless its `permissions` say so.

| Permission | Grants |
| --- | --- |
| `session.select` | The server may switch Rex.app to a session it lists as its own. |
| `ssh-agent` | Prexy forwards your SSH agent into every session of that server. This is `ssh -A`, made permanent: read [the exposure](docs/configuration.md#ssh-agent-forwarding) first. |

Before it allows a `session.select`, Prexy asks the server for its sessions
and checks that the session is among them.
[Details](docs/how-it-works.md#what-sessionselect-requires).

## Documentation

- [Configuration and running](docs/configuration.md): every key, listeners,
  the ways to reach a server, SSH agent forwarding, the service commands.
- [How Prexy works](docs/how-it-works.md): what is checked, rebuilt, refused
  and dropped.
- [Security](docs/security.md): threat model, accepted risks, known gaps.

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE).
