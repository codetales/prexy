# Prexy

Prexy lets you turn on Rex.app's Remote Control and choose what each
untrusted Rex server can ask your Mac to do.

Remote Control is a global Rex.app setting. With it enabled, a server you
connect to directly can ask Rex.app to open URLs and files, add hosts, or
change settings. Put Prexy between Rex.app and untrusted servers such as
agent sandboxes and shared machines. Each server gets its own listener
and starts with no permissions for client actions or SSH agent forwarding.

Terminal sessions and normal commands still work through Prexy. Tools on
the server keep using `rex do` and `rex open`. Prexy refuses client
actions you haven't granted. Read the [security model](docs/security.md)
for the traffic that still gets through.

## Install

```sh
brew install codetales/tap/prexy
```

You can also download the archive for your OS and CPU from
[Releases](https://github.com/codetales/prexy/releases), extract it, and put
`prexy` on your `PATH`. If you have Go 1.27.5 or later, you can install
from source with `go install github.com/codetales/prexy/cmd/prexy@latest`.

Prexy supports macOS and Linux on arm64 and amd64. The steps below use
Rex.app on macOS. Both Rex.app and the Rex server must support Rex API
revision 31. See the [Rex.app test results](docs/security.md#observed-with-rexapp-100-2026-12-15)
and [remaining checks](docs/security.md#not-yet-verified-against-rexapp).

## Quick start

1. **Get the server ready.** This example uses an SSH host called
   `devbox`. Install `socat` and start Rex on that host. SSH must log in
   without prompting as the user who runs Rex. Set `ForwardAgent no` for
   the host in SSH's configuration. Check that SSH can find both `socat`
   and the running server's `unix://` endpoint.

   ```sh
   ssh -a -o BatchMode=yes devbox 'command -v socat && rex --autostart=false whoami --json'
   ```

   See [SSH setup and its common errors](docs/configuration.md#ssh-hosts),
   or choose a [different upstream type](docs/configuration.md#upstreams).

2. **Configure Prexy.** Create `~/.config/prexy/config.toml`. If you set
   `XDG_CONFIG_HOME`, use `$XDG_CONFIG_HOME/prexy/config.toml` instead.

   ```toml
   [[upstream]]
   name = "Devbox"
   listen = "~/.prexy/devbox.sock"
   ssh = { host = "devbox" }
   permissions = ["session.select"]
   ```

3. **Start the listener.** Run `prexy setup` on your Mac. It installs and
   starts a user LaunchAgent and prints the endpoint for each host. For a
   foreground run, including on Linux, use `prexy run`.

4. **Connect Rex.app through Prexy.** Add a host in Rex.app using the
   absolute path printed by `prexy setup`, for example
   `/Users/me/.prexy/devbox.sock`. Open a terminal on the host to check
   that it connects.

5. **Enable Remote Control.** Remove direct entries for untrusted hosts
   from Rex.app and disconnect any direct connections to them before you
   turn on Remote Control under **Settings → Server → Client Info**.
   Reach every untrusted host through Prexy while the switch is on. For
   an SSH, sandbox, or container upstream, leave Rex on its Unix socket
   and remove any network listener or published Rex port you no longer need.
   See [Using Prexy for untrusted hosts](docs/security.md#using-prexy-for-untrusted-hosts).

After a configuration change or upgrade, restart with `prexy start` if
you use the macOS service. `prexy status` shows the service state and
log path. See [Troubleshooting](docs/configuration.md#troubleshooting)
if a host fails to connect or an action is refused.

## Permissions

| Permission | Grants |
| --- | --- |
| `session.select` | Lets the server ask Rex.app to switch to a session the server lists as its own. See [what Prexy checks](docs/how-it-works.md#what-sessionselect-requires). |
| `ssh-agent` | Forwards your SSH agent into the server's sessions while Prexy runs. The server can request signatures from your agent. See [requirements and exposure](docs/configuration.md#ssh-agent-forwarding). |
| `open` | Controls which web, localhost and file URLs the server can ask Rex.app to open. Configure it in the permissions table. See [Rex open permissions](docs/open-permissions.md). |

Omit `permissions` or set it to `[]` to disable all grants. To try
`session.select`, open two sessions on the proxied host. In a terminal
there, use `rex client ls --short=false` for Rex.app's client ID and
`rex ls --short=false` for the other session's ID. Replace the
placeholders below with those IDs:

```sh
rex -C 'APP_CLIENT_ID' do session.select session_id='OTHER_SESSION_ID'
```

## Documentation

- [Configuration and running](docs/configuration.md) covers the file,
  upstreams, service commands, and troubleshooting.
- [Rex open permissions](docs/open-permissions.md) covers URL rules and local forwards.
- [How Prexy works](docs/how-it-works.md) describes what it checks, relays,
  and refuses.
- [Security model](docs/security.md) covers the threat model, known gaps,
  and what has been tested.
- [Reporting vulnerabilities](SECURITY.md) explains how to report privately.

## License

[MIT](LICENSE).
