# Prexy

Prexy is a proxy for Rex.app that lets you safely enable Remote Control.

> **Note:** Prexy is an interim solution until Rex.app has more
> fine-grained permissions of its own.

## Why Prexy

**Remote Control** is a setting in
[Rex](https://www.superlogical.com/rex)'s Mac app. With it on, any
server the Rex.app is connected to can ask the app to do things on your Mac:
open a URL or file, switch to another session, open a tab, change a
setting.

**Why turn it on.** It can make working on remote machines feel more
local. A tool on a remote machine can open a page in your Mac's browser,
as `gh auth login` does with its sign-in page. `rex open report.pdf` can
open a file from a remote machine on your Mac. An agent that needs your
attention can switch Rex.app to its session.

**Why Remote Control is dangerous.** The setting applies to every
server, and grants everything. Any program that runs on a connected
machine as the Rex user (or with root permissions) can make these requests:
an AI agent, a compromised dependency, another user on a shared host. Such a
program can
[send keystrokes to a terminal on your Mac](docs/security.md#sending-keystrokes-to-your-mac)
or [change the command new local terminals run](docs/security.md#changing-the-startup-command).
In effect, turning Remote Control on allows remote code execution on
your Mac from every server the app connects to directly.

**How Prexy helps.** Prexy sits between Rex.app and a server, and you
connect to the server through it. Permissions are explicitly granted per
server as needed. All actions are blocked by default. See
[Permissions](docs/configuration.md#permissions) for details.

> **Note**: Prexy supports only 3 permissions today:
> - [switching Rex.app to one of its own sessions](#quick-start),
> - [opening URLs and files that your rules allow](docs/open-permissions.md#trying-a-url-and-a-file),
> - [using your SSH agent](docs/configuration.md#checking-ssh-agent-forwarding).
>
> More permissions will follow

> **Note:** Terminal output still reaches Rex.app unchecked, escape sequences
> included. E.g. a program on the server can
> [write to your clipboard](docs/security.md#writing-to-your-clipboard)
> that way. Read the [security model](docs/security.md) before you rely
> on Prexy.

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

Release builds exist for macOS and Linux on arm64 and amd64. This guide
covers macOS with Rex.app. For Linux, see
[In the foreground and on Linux](docs/configuration.md#in-the-foreground-and-on-linux).

## Quick start

Prexy can reach a Rex server over SSH, in a Docker container, in a
[Docker Sandbox](https://docs.docker.com/ai/sandboxes/) (`sbx`), or
directly on a Unix socket or an HTTP(S) address. For anything else, give
Prexy a command that connects to the server's socket, such as
`kubectl exec` running `socat` in a pod.

This quick start uses SSH. See the [upstream docs](docs/configuration.md#upstreams)
for other examples.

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
   starts with `unix://`. See [SSH setup](docs/configuration.md#ssh)
   for more.

2. **Configure Prexy.** Create `~/.config/prexy/config.toml`. If you set
   `XDG_CONFIG_HOME`, use `$XDG_CONFIG_HOME/prexy/config.toml` instead.

   ```toml
   [[upstream]]
   name = "Devbox"
   listen = "~/.prexy/devbox.sock"
   ssh = { host = "devbox" }
   permissions = ["session.select"]
   ```

   Each server has an `[[upstream]]` entry, so these pages call a
   configured server an upstream.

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
   Error: Prexy does not permit upstream "Devbox" to perform "client.tab.new" on this computer; nothing was done.
   ```

   To see the default, remove the `permissions` line and run
   `prexy reload` on your Mac. After Rex.app reconnects, look up its
   client ID again. Both requests are now refused, and you can still
   type in the terminal. Restore the line and reload to allow switching
   sessions again.

If a server fails to connect or an action is refused, see
[Troubleshooting](docs/configuration.md#troubleshooting).

## Commands

| Command | Use |
| --- | --- |
| `prexy setup` | Install and start the macOS service. |
| `prexy reload` | Check the configuration, then restart the service to apply it. |
| `prexy start` | Start the service, or restart it after an upgrade. |
| `prexy stop` | Stop the service. |
| `prexy status` | Show the service state and the log path. |
| `prexy run` | Run in the foreground. |

[Running Prexy](docs/configuration.md#running-prexy) has the details.

## Documentation

- [Configuration and running](docs/configuration.md): the file, upstreams,
  permissions, commands, and troubleshooting.
- [How Prexy works](docs/how-it-works.md): what it checks, relays, and
  refuses.
- [Security model](docs/security.md): the threat model, what still reaches
  Rex.app, and known gaps.
- [Limits](docs/limits.md): the fixed bounds on what a server can make
  Prexy do.
- [Reporting vulnerabilities](SECURITY.md) and [contributing](CONTRIBUTING.md).

## License

[MIT](LICENSE).
