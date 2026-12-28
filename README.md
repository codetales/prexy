# Prexy

Prexy lets you turn on Rex.app's Remote Control and choose what each
untrusted Rex server can ask your Mac to do.

[Rex](https://www.superlogical.com/rex) is a terminal multiplexer, and
Rex.app is its Mac client. Remote Control is a global Rex.app setting.
With it enabled, a server you connect to directly can ask Rex.app to open
URLs and files, add hosts, or change settings. Put Prexy between Rex.app
and untrusted servers such as AI agent sandboxes and shared machines. Each
server gets its own listener and its own permissions, and starts with none.
Prexy's configuration has an `[[upstream]]` entry for each server, so
these pages call a configured server an upstream.

Through Prexy:

- **Terminals work as before.** Sessions, input, output and the requests
  Rex.app makes itself pass through.
- **A server can ask for three things, each only if you grant it:**
  switching Rex.app to one of its sessions, using your SSH agent, and
  opening URLs that match rules you write. See [Permissions](#permissions).
- **Everything else a server asks of your Mac is refused.** That covers
  every other client action that `rex do` can request, such as changing
  settings or adding hosts, any `rex open` you haven't allowed, and
  reverse forwards (`rex forward new -R`). No setting allows these.

Terminal output still reaches Rex.app unchecked, escape sequences
included. A program on the server can write your clipboard that way, for
example. Read the [security model](docs/security.md) before you rely on
Prexy.

## Install

```sh
brew install codetales/tap/prexy
```

You can also download the archive for your OS and CPU from
[Releases](https://github.com/codetales/prexy/releases), extract it, and put
`prexy` on your `PATH`. Each release lists its changes and has build
provenance that you can check with the GitHub CLI:

```sh
gh attestation verify prexy_1.2.3_darwin_arm64.tar.gz --repo codetales/prexy
```

If you have Go 1.27.5 or later, you can install from source with
`go install github.com/codetales/prexy/cmd/prexy@latest`.

Release builds exist for macOS and Linux on arm64 and amd64. macOS with
Rex.app is the focus for now, and what this guide covers. The Linux
builds are for Rex clients on other platforms as they ship. There,
[run Prexy in the foreground or under your service manager](docs/configuration.md#in-the-foreground-and-on-linux).

Rex.app and the Rex server must both support Rex API revision 31.
`rex version` prints the revisions a build supports.

> **Test status.** The automated tests run Prexy against a real Rex
> server with a stand-in for Rex.app. The checks with Rex.app itself were
> made on an earlier build and haven't been repeated for this one. The
> `ssh` upstream, the macOS service and `rex open` have not been tried
> with Rex.app. [Compatibility](docs/compatibility.md) has the details.

## Quick start

1. **Get the server ready.** This example uses an SSH host called
   `devbox`. On that host:

   - Rex is running.
   - `socat` is installed.
   - SSH logs in without prompting, as the user who runs Rex.
   - `ForwardAgent no` is set for the host in your SSH configuration.

   Check from your Mac that SSH finds both programs:

   ```sh
   ssh -a -o BatchMode=yes devbox 'command -v socat && rex --autostart=false whoami --json'
   ```

   The output should have the path of `socat` and an `"endpoint"` that
   starts with `unix://`. See [SSH setup](docs/configuration.md#ssh),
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

   For a server in an sbx sandbox or a Docker container, replace the
   `ssh` line with `sbx = { sandbox = "dev" }` or
   `docker = { container = "web-1", user = "dev" }`. Step 1 then needs
   only Rex and `socat` inside it.

3. **Start the listener.** Run `prexy setup` on your Mac. It installs and
   starts a user LaunchAgent and prints the endpoint for each upstream.

4. **Connect Rex.app through Prexy.** Add a host in Rex.app using the
   absolute path printed by `prexy setup`, for example
   `/Users/me/.prexy/devbox.sock`. Open a terminal on that host to check
   that it connects.

5. **Enable Remote Control.** First remove Rex.app's direct entries for
   untrusted servers and disconnect from them. Then turn on Remote Control
   under **Settings → Server → Client Info**. While it is on, reach every
   untrusted server through Prexy.
   [Using Prexy for untrusted servers](docs/security.md#using-prexy-for-untrusted-servers)
   has the full list of what to close.

6. **Watch it work.** Open two sessions on `devbox`. In a terminal there,
   `rex client ls --short=false` shows Rex.app's client ID and
   `rex ls --short=false` shows the session IDs. Ask for something the
   configuration allows, then for something it doesn't:

   ```sh
   rex -C 'APP_CLIENT_ID' do session.select session_id='OTHER_SESSION_ID'
   rex -C 'APP_CLIENT_ID' do client.tab.new
   ```

   Rex.app switches to the other session. The second command opens
   nothing and prints Prexy's refusal:

   ```
   Prexy does not permit upstream "Devbox" to perform client.tab.new on this computer; nothing was done.
   ```

After a configuration change, run `prexy reload`. After an upgrade, run
`prexy start`. `prexy status` shows the service state and log path. See
[Troubleshooting](docs/configuration.md#troubleshooting) if a server
fails to connect or an action is refused.

## Permissions

An upstream without `permissions` is granted nothing. These three are
the only permissions.

| Permission | Grants |
| --- | --- |
| `session.select` | The server can ask Rex.app to switch to a session the server lists as its own. |
| `ssh-agent` | Prexy forwards your SSH agent into the server's sessions while it runs. The server can have your agent sign, as with `ssh -A`. |
| `open` | `rex open` on the server can open the web, localhost and file URLs that your rules allow. |

[Permissions](docs/configuration.md#permissions) shows how to write each
one and what it exposes.

## Documentation

- [Configuration and running](docs/configuration.md): the file, upstreams,
  permissions, commands, and troubleshooting.
- [Open permissions](docs/open-permissions.md): URL rules and local
  forwards for `rex open`.
- [How Prexy works](docs/how-it-works.md): what it checks, relays, and
  refuses.
- [Security model](docs/security.md): the threat model, what still reaches
  Rex.app, and known gaps.
- [Limits](docs/limits.md): the fixed bounds on what a server can make
  Prexy do.
- [Compatibility](docs/compatibility.md): supported Rex versions and what
  has been tested with Rex.app.
- [Reporting vulnerabilities](SECURITY.md) and [contributing](CONTRIBUTING.md).

## License

[MIT](LICENSE).
