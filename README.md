# prexy

prexy lets you turn on Rex.app's Remote Control without handing your Mac to
every server you connect to.

Remote Control lets a Rex server drive your client. Tools that run on the
server rely on it: [workmux](https://github.com/raine/workmux), for one,
needs it to switch Rex.app to another session. But the switch is global and
all-or-nothing. Once it is on, any process on any connected server can act
on your Mac, for example open a URL in your browser:

```console
sandbox$ rex open https://example.com
```

prexy sits between Rex.app and the servers you don't trust, such as agent
sandboxes and remote dev boxes. Each server gets only what you grant it, and
every server starts with nothing. [docs/security.md](docs/security.md) lists
what a server can otherwise do, and what prexy does about it.

Nothing changes on the remote side. Tools and agents there keep using
`rex do`, `rex open` and the rest of Rex's tooling.

**Status: early release.** prexy pins Rex API revision 31. macOS is the
primary platform; Linux builds exist, without the service commands. Some
behaviour is [not yet verified against Rex.app](docs/security.md#not-yet-verified-against-rexapp).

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
   name = "Boxy"
   listen = "~/.prexy/boxy.sock"
   command = ["sbx", "exec", "boxy", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
   permissions = ["session.select"]
   ```

2. Run `prexy setup`. It installs a LaunchAgent, starts prexy and prints each
   listener's endpoint. On Linux, run `prexy run` instead.
3. In Rex.app, add a host whose endpoint is the socket's absolute path, such
   as `/Users/me/.prexy/boxy.sock`. Remove any host entry that reaches the
   same server directly.
4. Turn on Remote Control in Rex.app (Settings → Server → Client Info). The
   switch is global, so from then on reach every untrusted server through
   prexy, never directly.

After changing the configuration or upgrading prexy, run `prexy start`.

## Permissions

A server may do nothing unless its `permissions` say so.

| Permission | Grants |
| --- | --- |
| `session.select` | The server may switch Rex.app to one of its own sessions. |
| `ssh-agent` | prexy forwards your SSH agent into every session of that server. This is `ssh -A`, made permanent: read [the exposure](docs/configuration.md#ssh-agent-forwarding) first. |

While a configured server can't be reached, prexy refuses `session.select`
on the others, because it can't tell whose a session is. Set
`may_be_offline = true` on servers that are often off.
[Details](docs/how-it-works.md#what-sessionselect-requires).

## Documentation

- [Configuration and running](docs/configuration.md): every key, listeners,
  command upstreams, SSH agent forwarding, the service commands.
- [SSH hosts](docs/ssh-hosts.md): reaching a server over `ssh`.
- [How prexy works](docs/how-it-works.md): what is checked, rebuilt, refused
  and dropped.
- [Limits](docs/limits.md): the bounds on what a server can make prexy do.
- [Security](docs/security.md): threat model, accepted risks, known gaps.
- [Manual checklist](docs/manual-checklist.md): checks to run with Rex.app.
- [Contributing](CONTRIBUTING.md) and
  [protocol upgrades](docs/protocol-upgrade.md).

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE).
