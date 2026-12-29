# Configuration and running

Prexy reads `~/.config/prexy/config.toml` by default. If `XDG_CONFIG_HOME`
is set, it reads `$XDG_CONFIG_HOME/prexy/config.toml`. Use
`prexy run --config PATH` or `prexy setup --config PATH` to choose a file.

- [Overview](#overview)
- [Examples](#examples)
- [Listeners](#listeners)
- [Upstreams](#upstreams)
  - [What `ssh`, `sbx` and `docker` need](#what-ssh-sbx-and-docker-need)
  - [SSH](#ssh)
  - [sbx](#sbx)
  - [Docker](#docker)
  - [Your own command](#your-own-command)
  - [Direct endpoint](#direct-endpoint)
- [Permissions](#permissions)
  - [SSH agent forwarding](#ssh-agent-forwarding)
  - [Checking SSH agent forwarding](#checking-ssh-agent-forwarding)
- [Running Prexy](#running-prexy)
  - [As a macOS service](#as-a-macos-service)
  - [In the foreground and on Linux](#in-the-foreground-and-on-linux)
  - [Uninstalling](#uninstalling)
- [Troubleshooting](#troubleshooting)

## Overview

The TOML file needs at least one `[[upstream]]` table. Each table describes
one Rex server and the listener Rex.app uses to reach it. Give each table
a unique `name`, a unique `listen` address, and exactly one way to reach
the server.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
permissions = ["session.select"]
```

| Key | Meaning |
| --- | --- |
| `name` | Name used in logs and refusal messages. |
| `listen` | Where Rex.app connects. See [Listeners](#listeners). |
| `ssh`, `sbx`, `docker`, `command`, `endpoint` | How Prexy reaches the Rex server. Choose one. See [Upstreams](#upstreams). |
| `socket` | Optional remote Unix socket path for `ssh`, `sbx`, or `docker`. Prexy discovers it by default. |
| `permissions` | Optional. What the server may ask of your Mac. Omitted or empty grants nothing. See [Permissions](#permissions). |
| `ssh_agent_socket` | Optional local agent socket. Allowed only with the `ssh-agent` permission. Defaults to Prexy's `SSH_AUTH_SOCK`. See [SSH agent forwarding](#ssh-agent-forwarding). |
| `local_forwards` | Optional list of the server's loopback ports to forward to your Mac, for `rex open` on localhost URLs. See [Localhost](open-permissions.md#localhost). |

`ssh`, `sbx` and `docker` are inline tables with these keys:

| Key | In | Meaning |
| --- | --- | --- |
| `host` | `ssh` | Required. The SSH host. See [SSH](#ssh). |
| `sandbox` | `sbx` | Required. The sandbox name. See [sbx](#sbx). |
| `container` | `docker` | Required. The container name or ID. See [Docker](#docker). |
| `user` | `docker` | Optional. The user who runs Rex in the container. |
| `rex_path`, `socat_path` | all three | Optional. Absolute paths of `rex` and `socat` on the server's machine, for when they aren't on its `PATH`. See [What `ssh`, `sbx` and `docker` need](#what-ssh-sbx-and-docker-need). |

Prexy rejects unknown keys and doesn't start with a mistake in the file.
Run `prexy reload` to apply file changes to the service, or stop and
start `prexy run`.

## Examples

**A Docker Sandbox for AI agents, with nothing granted.** Terminals work, and
every request to act on your Mac is refused.

```toml
[[upstream]]
name = "Agents"
listen = "~/.prexy/agents.sock"
sbx = { sandbox = "dev" }
```

**A development machine with every permission.** Programs there can
switch Rex.app to their sessions, use the SSH agent named by
`ssh_agent_socket`, open GitHub's device sign-in page, and open the
server's port 3000 in your browser. The upstream's own keys come before
the `[upstream.permissions]` header.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
ssh_agent_socket = "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
local_forwards = [3000]

[upstream.permissions]
"session.select" = true
"ssh-agent" = true

[upstream.permissions.open]
localhost = { http = [3000] }

[upstream.permissions.open.https]
allow = [{ origin = "github.com", paths = ["/login/device"] }]
```

**Several servers, each with its own permissions.** An SSH host that
can switch sessions and use your SSH agent, a Docker container that can
only switch sessions, and a Kubernetes pod with nothing granted.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
permissions = ["session.select", "ssh-agent"]

[[upstream]]
name = "Web"
listen = "~/.prexy/web.sock"
docker = { container = "web-1", user = "dev" }
permissions = ["session.select"]

[[upstream]]
name = "Pod"
listen = "~/.prexy/pod.sock"
command = [
  "kubectl", "exec", "-i", "dev-0", "--",
  "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock",
]
```

## Listeners

**Unix socket (recommended).** Set `listen` to a path such as
`~/.prexy/devbox.sock`, `/absolute/path.sock`, or
`unix:///absolute/path.sock`. Start Prexy before adding the host in Rex.app.
Use the expanded absolute path, without a `unix://` prefix, as the Rex.app
endpoint.

Prexy creates missing directories with mode `0700` and the socket with
mode `0600`. Keep it in a directory only your user can write. Prexy warns
if other users can write to the parent directory. The full path can be at
most 103 bytes after expansion. Prexy removes the socket on a clean exit
and replaces a stale socket left by a crash. An active listener or a
regular file at the same path causes startup to fail.

**Loopback TCP.** Use a fixed port on a loopback address, for example
`127.0.0.1:47311`, `[::1]:47311`, or `localhost:47311`. Enter the
matching HTTP URL in Rex.app, for example `http://127.0.0.1:47311`.
Every local user and process can connect to this listener. Prexy logs a
warning at startup. See the [TCP listener risks](security.md#known-gaps).

## Upstreams

Choose one connection method per server. Each example shows the setting
to put in an upstream table alongside `name` and `listen`.

| Where Rex runs | Setting |
| --- | --- |
| SSH host | `ssh = { host = "devbox" }` |
| [Docker Sandbox](https://docs.docker.com/ai/sandboxes/) | `sbx = { sandbox = "dev" }` |
| Docker container | `docker = { container = "web-1", user = "dev" }` |
| Anywhere a local command can reach | `command = ["program", "arg1", "arg2"]` |
| Unix socket or HTTP(S) address that Prexy can reach | `endpoint = "unix:///run/user/1000/rex/server.sock"` |

### What `ssh`, `sbx` and `docker` need

The machine running Prexy needs `ssh`, `sbx`, or `docker` on its `PATH`.
The remote side needs a running Rex server on a Unix socket and `socat`
as the bridge. The remote command must run as the user who owns the
socket.

These transports use the server's Unix socket so that you can keep Rex
off the network. See
[Using Prexy for untrusted servers](security.md#using-prexy-for-untrusted-servers).

By default Prexy finds the socket by running
`rex --autostart=false whoami --json` on the server's machine. It caches
the path and asks again if the bridge command fails. The discovery command
and each bridge use the `PATH` that a non-interactive command gets there.
Set `rex_path` or `socat_path` in the upstream's inline table when that
`PATH` doesn't include them:

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox", rex_path = "/opt/homebrew/bin/rex", socat_path = "/opt/homebrew/bin/socat" }
```

To skip discovery, set `socket` in the upstream table. Use the path from
the `endpoint` field of `rex --autostart=false whoami --json`, without
the `unix://` prefix:

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
socket = "/run/user/1000/rex/server.sock"
```

`socket`, `rex_path`, and `socat_path` take absolute paths of up to
255 bytes using ASCII letters, digits, and `.`, `_`, `+`, `@`, `-`,
or `/`.

### SSH

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
```

Set `host` to a name from `~/.ssh/config`, a hostname, or `user@host`.
Configure the user, port, key, and any jump host in SSH's configuration.
Set `ForwardAgent no` there for untrusted hosts. Prexy's `ssh-agent`
permission governs Rex's agent tunnel only. OpenSSH's own agent forwarding
follows SSH's settings.

Connect manually once with `ssh -a devbox true` to confirm the host key.
Then check that SSH can connect without prompting, with
`ssh -a -o BatchMode=yes devbox true`.

The macOS service doesn't inherit your shell's environment. If SSH finds
your key through an agent that only your shell's `SSH_AUTH_SOCK` names,
set `IdentityAgent` for the host in `~/.ssh/config`.

Prexy disables terminal allocation (`-T`), runs SSH in `BatchMode=yes`,
and gives it `ConnectTimeout=10`. It reuses one SSH connection with
`ControlMaster=auto`, `ControlPath=~/.prexy/ssh/%C`, and
`ControlPersist=10m`. The shared connection can stay open for ten minutes
after the last use, including after Prexy stops.

- To check the shared connection, run
  `ssh -o ControlPath=~/.prexy/ssh/%C -O check devbox` while Rex.app is
  connected. If it reports `Master running` but new panes are slow, check
  the remote shell's non-interactive startup scripts.
- To close it, use
  `ssh -o ControlPath=~/.prexy/ssh/%C -O exit devbox`.
- If SSH reports `ControlPath too long`, use a [command upstream](#your-own-command)
  with a shorter SSH control socket path.

### sbx

```toml
[[upstream]]
name = "Agents"
listen = "~/.prexy/agents.sock"
sbx = { sandbox = "dev" }
```

`sbx` is the CLI of
[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/). Use the
sandbox name that `sbx exec` accepts. Verify the server with
`sbx exec dev rex --autostart=false whoami --json`.

### Docker

```toml
[[upstream]]
name = "Web"
listen = "~/.prexy/web.sock"
docker = { container = "web-1", user = "dev" }
```

Use a container name or ID. Set `user` if Rex runs as a different user
from the container's configured default. Verify the server with
`docker exec --user dev web-1 rex --autostart=false whoami --json`.

The macOS service doesn't see a `DOCKER_HOST` or `DOCKER_CONTEXT` that is
set only in your shell. To reach another Docker context from the service,
use a [command upstream](#your-own-command) that names it:

```toml
[[upstream]]
name = "Web"
listen = "~/.prexy/web.sock"
command = [
  "docker", "--context", "remote", "exec", "-i", "--user", "dev", "web-1",
  "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock",
]
```

### Your own command

Use a TOML array with the executable first. Prexy runs it directly, one
process per connection as needed, and uses its stdin and stdout for the
connection to Rex. Keep diagnostic output on stderr. The command must
provide a bidirectional byte stream. For a Rex socket in a Kubernetes pod:

```toml
[[upstream]]
name = "Pod"
listen = "~/.prexy/pod.sock"
command = [
  "kubectl", "exec", "-i", "dev-0", "--",
  "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock",
]
```

When a connection closes, Prexy stops the local process group. Use a
remote bridge that also exits when stdin closes. Command startup time
affects each new client connection and Prexy's queries. If the command
fails before the server responds, check the Prexy log for its stderr.

### Direct endpoint

```toml
[[upstream]]
name = "Local"
listen = "~/.prexy/local.sock"
endpoint = "unix:///run/user/1000/rex/server.sock"
```

Set `endpoint` to `unix:///absolute/path.sock`, `https://host:port`, or
`http://host:port`. For HTTP(S), give the host and port only. Prefer a
Unix socket where available, or HTTPS when crossing a network. Prexy
validates HTTPS certificates against its system trust store. An
`http://` endpoint leaves that connection unencrypted. Give Rex.app the
address in `listen` so its requests still pass through Prexy.

## Permissions

`permissions` says what a server may ask of your Mac. There are three
permissions today, and nothing else can be granted. More permissions
will follow.

| Permission | Grants |
| --- | --- |
| `session.select` | The server can ask Rex.app to switch to a session the server lists as its own. See [what Prexy checks](how-it-works.md#what-sessionselect-requires). |
| `ssh-agent` | Prexy forwards your SSH agent into the server's sessions. See [SSH agent forwarding](#ssh-agent-forwarding). |
| `open` | `rex open` on the server can open the URLs your rules allow. See [Open permissions](open-permissions.md). |

Write `permissions` as a list when you need only the first two:

```toml
permissions = ["session.select", "ssh-agent"]
```

Write it as a table to add URL rules. The table form is the only way to
grant `open`:

```toml
[upstream.permissions]
"session.select" = true
"ssh-agent" = false

[upstream.permissions.open.https]
allow = [{ origin = "github.com", paths = ["/login/device"] }]
```

A `[upstream.permissions]` table belongs to the `[[upstream]]` above it.
Write the upstream's other keys, such as `local_forwards` and
`ssh_agent_socket`, above the `[upstream.permissions]` header. TOML reads
a key below a table header as part of that table, and Prexy then rejects
it as an unknown permission.

### SSH agent forwarding

With the `ssh-agent` permission, Prexy forwards your agent to existing and
new sessions on that upstream, subject to [per-upstream limits](limits.md).

Treat this permission like `ssh -A` for the time Prexy runs. A process
running as the Rex server's user, or as root on that machine, can have
your local agent sign requests, for example to log in or push as you.
It can't read your private keys. Use an agent that asks you to confirm
each request, or a separate agent that holds only the keys this server
needs.

- Prexy needs the `rex` command on your Mac. It runs
  `rex forward ssh-agent` through its own listener for each session.
  Rex.app usually provides `rex`. Check with `command -v rex` in the
  shell where you run `prexy setup`, since the service gets that shell's
  `PATH`.
- By default the forwarder uses the `SSH_AUTH_SOCK` that Prexy receives.
  If that variable is set only in your shell, the macOS service won't
  inherit it. Set `ssh_agent_socket` to the agent's absolute path or a
  path starting with `~/`. For example:

  ```toml
  ssh_agent_socket = "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  ```

- To start a forward by hand on a permitted upstream, target Prexy's
  listener explicitly with
  `rex -S "unix://$HOME/.prexy/devbox.sock" forward ssh-agent -s SESSION_ID`.
  Rex runs one forward per session and the latest one takes over. Prexy
  may restart its automatic forwarder if it exits.

See the [security model](security.md#ssh-agent-forwarding) for the checks
Prexy applies to agent tunnels.

### Checking SSH agent forwarding

Use a trusted server and an agent holding only test keys. Start with
the [quick start](../README.md#quick-start) configuration. Check that
Prexy uses the test agent's [socket](#ssh-agent-forwarding).

Run `ssh-add -l` on your Mac and note the test key's fingerprint. In a
Rex terminal on `devbox`, run the same command. If you already see that
fingerprint, check for another agent or SSH forwarding before continuing.

On your Mac, replace the quick start's permissions line with this one.

```toml
permissions = ["session.select", "ssh-agent"]
```

Run `prexy reload` on your Mac. Once the forward starts,
run `ssh-add -l` again on `devbox`. The same fingerprint should now
appear there. Remove `"ssh-agent"`, reload and check that it disappears.

To try this with a temporary agent and a disposable key, run the
integration tests from a checkout with Go, Rex and OpenSSH installed.

```sh
go test -v -count=1 -run '^TestSSHAgent(Forwarding|RefusedWithoutPermission)$' ./internal/proxy
```

## Running Prexy

| Command | Use |
| --- | --- |
| `prexy run [--config PATH] [-v]` | Run in the foreground. `-v` adds debug messages. `prexy` without a command does the same. |
| `prexy setup [--config PATH]` | Install and start the macOS LaunchAgent. Run as your logged-in user. |
| `prexy start` | Start the service, or restart it after upgrading Prexy. |
| `prexy reload` | Check the configuration file, then restart the service to apply it. With a mistake in the file, it prints the error and leaves the running Prexy alone. |
| `prexy stop` | Stop the service until the next login or `prexy start`. |
| `prexy status` | Show the service state and the log path. |
| `prexy version` | Print the version, commit and Go version. `prexy --version` does the same. |
| `prexy help` | Print the commands and the default configuration path. `prexy --help` does the same. |

A restart drops active connections. Rex.app sees the host disconnect and
reconnects when Prexy comes back.

### As a macOS service

The LaunchAgent at `~/Library/LaunchAgents/local.prexy.plist` starts
Prexy at login and restarts it after an error exit. Setup records the
executable path, the absolute config path, and your current `PATH`. Run
setup again if any of those change. For Homebrew installations it records
the stable `opt/prexy/bin/prexy` path so upgrades only require
`prexy start`.

The service gets the recorded `PATH` and nothing else from your shell.
Settings that exist only in your shell, such as `SSH_AUTH_SOCK` or
`DOCKER_HOST`, don't reach it.

The log is `~/Library/Logs/prexy.log`. Prexy doesn't rotate it. Prexy
limits how fast a server can add lines to it. To clear it, run
`prexy stop`, delete the file, and run `prexy start`.

### In the foreground and on Linux

Run `prexy run -v`. Prexy writes logs to stderr, with a `listening` line
for each upstream. Its `listen` value tells you the endpoint to give your
Rex client:

| Log line has | Endpoint for the client |
| --- | --- |
| `listen=unix:/Users/me/.prexy/devbox.sock` | `/Users/me/.prexy/devbox.sock` |
| `listen=tcp:127.0.0.1:47311` | `http://127.0.0.1:47311` |

Use Ctrl+C to stop, and start it again to apply configuration changes.

macOS is the platform Prexy is used and tested on, with Rex.app as the
client. The Linux builds are for Rex clients on other platforms as they
ship. `prexy setup`, `start`, `reload`, `stop` and `status` work only on
macOS. On Linux, run `prexy run` under your service manager. A systemd
user unit, saved as `~/.config/systemd/user/prexy.service`:

```ini
[Unit]
Description=Prexy

[Service]
ExecStart=%h/.local/bin/prexy run
Restart=on-failure

[Install]
WantedBy=default.target
```

Change `ExecStart` to where `prexy` is installed, then run
`systemctl --user enable --now prexy`. The unit doesn't get your shell's
environment. If Prexy can't find `ssh`, `docker`, `sbx` or `rex`, add an
`Environment=PATH=…` line to `[Service]`.

### Uninstalling

1. If you plan to connect directly to untrusted servers again, turn off
   Remote Control in Rex.app first.
2. Run `prexy stop` and delete `~/Library/LaunchAgents/local.prexy.plist`.
3. Remove the hosts that point at Prexy's listeners from Rex.app.
4. Close any shared SSH connection, as described under [SSH](#ssh).
5. Delete `~/.prexy`, `~/.config/prexy` and `~/Library/Logs/prexy.log`.
6. Run `brew uninstall prexy`, or delete the binary.

## Troubleshooting

In service mode the log is `~/Library/Logs/prexy.log`.

| Symptom | What to check |
| --- | --- |
| The socket is missing or Rex.app won't add it | Start Prexy and look for a `listening` line for that upstream. In service mode check `prexy status`. Use the expanded absolute socket path in Rex.app. |
| The socket exists but Rex.app won't connect | A running listener can still have an unreachable upstream. Look for `could not reach upstream` in the log and read its `err`. An `err` with `asking for the server's socket` means the `ssh`, `sbx` or `docker` command failed, or didn't find `rex` on the server's machine. Run the command from the `listening` line as the same user and with the same environment as Prexy. |
| It works in the foreground but fails as a service | Check the `PATH` saved by `prexy setup` and any shell-only settings your transport or agent uses. Rerun setup if the executable, config path, or `PATH` changed. |
| `no common API revision` | Run `rex version` on the server and check Rex.app's version. Both must support API revision 31. |
| An action prints `Prexy does not permit upstream …` | The upstream doesn't have the permission for that action. See [Permissions](#permissions) for what can be granted. |
| `session.select` fails | Check the permission and Rex.app's Remote Control switch. Use the full session ID from `rex ls --short=false` on the requesting server. Read the refusal reason in the log. If Prexy can't list the sessions within two seconds, check how long the upstream takes to connect. |
| `rex open` is refused | The refusal says which rule failed: the scheme, the open policy, the localhost port, or a missing local forward. Check the upstream's `permissions.open` against [Open permissions](open-permissions.md). The log records the refusal without the URL. |
| A localhost `rex open` is refused | The port must be listed under the URL's scheme in `permissions.open.localhost`. Look for `local forward ready` for that port. If the log has `local forward exited` instead, check that Prexy can find `rex` and that the upstream has a session. See [Localhost](open-permissions.md#localhost). |
| `ssh-add -l` on the upstream shows no keys | Check the `ssh-agent` permission and look for `SSH agent forwarding` lines in the log. Prexy needs `rex` on its `PATH`. In service mode set `ssh_agent_socket`. If the terminal still sees another agent, check whether its shell startup files set `SSH_AUTH_SOCK`. An upstream gets forwarding in at most 32 sessions. |
| TCP listener returns 403 | Read the reason in the log's `refused a request` line. Use a Unix socket if Rex.app sends browser headers on TCP. |
