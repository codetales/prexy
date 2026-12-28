# Configuration and running

Prexy reads `~/.config/prexy/config.toml` by default. If `XDG_CONFIG_HOME`
is set, it reads `$XDG_CONFIG_HOME/prexy/config.toml`. Use
`prexy run --config PATH` or `prexy setup --config PATH` to choose a file.

The TOML file needs at least one `[[upstream]]` table. Each table describes
one Rex server and its listener. Give each table a unique `name`, a unique
`listen` address, and exactly one way to reach the server.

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
| `permissions` | Optional list of existing grants or table with `"session.select"`, `"ssh-agent"` and an `open` policy. Omission grants nothing. See [Permissions](../README.md#permissions). |
| `local_forwards` | Optional list of upstream loopback ports to forward to local loopback ports while Prexy runs. See [Rex open permissions](open-permissions.md#localhost). |
| `ssh_agent_socket` | Optional local agent socket for the `ssh-agent` permission. Defaults to Prexy's `SSH_AUTH_SOCK`. See [SSH agent forwarding](#ssh-agent-forwarding). |

Prexy rejects unknown keys. If you used an older configuration with
`may_be_offline`, delete that line. Unreachable hosts no longer affect
`session.select` on other hosts. Restart Prexy to apply file changes.

## Listeners

**Unix socket (recommended).** Set `listen` to a path such as
`~/.prexy/devbox.sock`, `/absolute/path.sock`, or
`unix:///absolute/path.sock`. Start Prexy before adding the host in Rex.app.
Use the expanded absolute path, without a `unix://` prefix, as the Rex.app
endpoint.

Prexy creates missing directories with mode `0700` and the socket with
mode `0600`. Keep it in a directory only your user can write. Prexy warns
if the parent directory is writable by others. The full path can be at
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
| sbx sandbox | `sbx = { sandbox = "dev" }` |
| Docker container | `docker = { container = "web-1", user = "dev" }` |
| Anywhere a local command can reach | `command = ["program", "arg1", "arg2"]` |
| Unix socket or HTTP(S) address that Prexy can reach | `endpoint = "unix:///run/user/1000/rex/server.sock"` |

### SSH hosts, sandboxes and containers

The machine running Prexy needs `ssh`, `sbx`, or `docker` on its
`PATH`, depending on the upstream. The remote host, sandbox, or container
needs a running Rex server on a Unix socket and `socat` as the bridge.
The remote command must run as the user who owns the socket.

By default Prexy finds the socket by running
`rex --autostart=false whoami --json` on the server's machine. It caches
the path and asks again if the bridge command fails. The discovery command
and each bridge use the non-interactive command's `PATH`. Set
`rex_path` or `socat_path` in the upstream's inline table when that
`PATH` doesn't include them:

```toml
ssh = { host = "devbox", rex_path = "/opt/homebrew/bin/rex", socat_path = "/opt/homebrew/bin/socat" }
```

To skip discovery, set `socket = "/run/user/1000/rex/server.sock"` in
the upstream table. Use the path from the `endpoint` field of
`rex --autostart=false whoami --json`, without the `unix://` prefix.
`socket`, `rex_path`, and `socat_path` take absolute paths of up to
255 bytes using ASCII letters, digits, and `.`, `_`, `+`, `@`, `-`,
or `/`.

- **sbx.** Use the name that `sbx exec` accepts. Verify the server using
  `sbx exec dev rex --autostart=false whoami --json`.
- **Docker.** Use a container name or ID. Set `user` if Rex runs as a
  different user from the container's configured default. Verify using
  `docker exec --user dev web-1 rex --autostart=false whoami --json`.
  Under launchd, shell-only `DOCKER_HOST` and `DOCKER_CONTEXT` settings
  aren't passed to Docker.
- **SSH.** Configure a non-interactive login as described below.

These transports use the server's Unix socket so you can keep Rex off
the network. Start Rex with its Unix socket and turn off each unused
direct route, including extra listeners and container port mappings. See
[Using Prexy for untrusted hosts](security.md#using-prexy-for-untrusted-hosts).

### SSH hosts

Set `host` to a name from `~/.ssh/config`, a hostname, or `user@host`.
Configure the user, port, key, and any jump host in SSH's configuration.
Set `ForwardAgent no` for untrusted hosts in that configuration. Prexy's
`ssh-agent` permission governs Rex's agent tunnel. OpenSSH agent forwarding
uses SSH's own settings.

Connect manually once with `ssh -a devbox true` to confirm the host key.
Then check that SSH can connect with `ssh -a -o BatchMode=yes devbox true`.
If your key requires unlocking, it must be usable from Prexy's environment,
including when Prexy runs under launchd.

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

### Your own command

Use a TOML array with the executable first. Prexy runs it directly, one
process per connection as needed, and uses its stdin and stdout for the
connection to Rex. Keep diagnostic output on stderr. The command must
provide a bidirectional byte stream. For a Rex socket in a Kubernetes pod:

```toml
command = [
  "kubectl", "exec", "-i", "dev-0", "--",
  "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock",
]
```

When a connection closes, Prexy stops the local process group. Use a
remote bridge that also exits when stdin closes. Command startup time
affects each new client connection and Prexy's queries. If the command
fails before the upstream responds, check the Prexy log for its stderr.

### Direct endpoint

Set `endpoint` to `unix:///absolute/path.sock`, `https://host:port`, or
`http://host:port`. For HTTP(S), give the host and port only. Prefer a
Unix socket where available, or HTTPS when crossing a network. Prexy
validates HTTPS certificates against its system trust store. An
`http://` endpoint leaves that connection unencrypted. Give Rex.app the
address in `listen` so its requests still pass through Prexy.

### SSH agent forwarding

With `permissions = ["ssh-agent"]`, Prexy automatically forwards your
agent to existing and new sessions on that upstream, subject to
[per-host limits](limits.md). To allow session switching too, use
`permissions = ["session.select", "ssh-agent"]`.

Treat this permission like `ssh -A` for the time Prexy runs. A process
running as the Rex server's user, or as root on that machine, can have
your local agent sign requests, for example to log in or push as you.
The agent retains your private keys. Use an agent that asks you to confirm
each request, or a separate agent that holds only the keys this host
needs.

- Install the `rex` CLI on the machine running Prexy and make sure
  Prexy's `PATH` includes it. Prexy runs `rex forward ssh-agent` through
  its own listener for each session.
- By default the forwarder uses the `SSH_AUTH_SOCK` that Prexy receives.
  If that variable is set only in your shell, macOS service mode won't
  inherit it. Set `ssh_agent_socket` to the agent's absolute path or a
  path starting with `~/`. For example:

  ```toml
  ssh_agent_socket = "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  ```

- Run `ssh-add -l` in a terminal on the upstream to verify that it sees
  the forwarded keys. If the terminal still sees its original agent,
  check whether its shell startup files set `SSH_AUTH_SOCK`.
- To start a forward by hand on a permitted upstream, target Prexy's
  listener explicitly with
  `rex -S "unix://$HOME/.prexy/devbox.sock" forward ssh-agent -s SESSION_ID`.
  Rex runs one forward per session and the latest one takes over. Prexy
  may restart its automatic forwarder if it exits.

See the [tunnel policy](security.md#ssh-agent-forwarding-ssh-agent) for
the checks Prexy applies.

## Running Prexy

### As a macOS service

| Command | Use |
| --- | --- |
| `prexy setup [--config PATH]` | Install and start the user LaunchAgent. Run as your logged-in user. |
| `prexy status` | See the service state and log location. |
| `prexy start` | Start or restart the service after editing the file or upgrading Prexy. |
| `prexy stop` | Stop the service until the next login or `prexy start`. |

The LaunchAgent at `~/Library/LaunchAgents/local.prexy.plist` starts
Prexy at login and restarts it after an error exit. It logs stdout and
stderr to `~/Library/Logs/prexy.log`. Setup records the executable path,
the absolute config path, and your current `PATH`. Run setup again if
any of those change. For Homebrew installations it records the stable
`opt/prexy/bin/prexy` path so upgrades only require `prexy start`.

To remove the service, run `prexy stop` and delete the plist. If you plan
to reconnect directly to untrusted servers, turn off Remote Control in
Rex.app first.

### In the foreground

Run `prexy run -v` on macOS or Linux. Prexy writes logs to stderr.
Use `--config PATH` for a custom file and Ctrl+C to stop it. Start it
again to apply configuration changes. On Linux, run `prexy run` under
your service manager for automatic startup.

A restart drops active connections. Rex.app will see the host disconnect
and has to reconnect when Prexy comes back.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The socket is missing or Rex.app won't add it | Start Prexy and look for a `listening` line for that upstream. In service mode check `prexy status` and `~/Library/Logs/prexy.log`. Use the expanded absolute socket path in Rex.app. |
| The socket exists but the host won't connect | A running listener can still have an unreachable upstream. Look for `asking for the server's socket` or `upstream request failed` in the log. Check the upstream command with the same user and environment as Prexy. |
| It works in the foreground but fails as a service | Check the `PATH` saved by `prexy setup` and any shell-only settings your transport or agent uses. Rerun setup if the executable, config path, or `PATH` changed. |
| `no common API revision` | Run `rex version` on the server and check Rex.app's version. Both must support API revision 31 for this Prexy version. |
| The host connects but `session.select` fails | Verify the permission and the global Remote Control switch. Use the full session ID from `rex ls --short=false` on the requesting server. Check the refusal reason in the log. If Prexy can't list the sessions within two seconds, check how long the upstream takes to connect. |
| A localhost `rex open` is refused | Check that the remote port is listed under the requested scheme in `permissions.open.localhost` and in the same upstream's `local_forwards`. Look for `local forward ready` for that port. If the forwarder exits, check that the service can find `rex` and the upstream has a default Rex session. See [Localhost](open-permissions.md#localhost). |
| TCP listener returns 403 | Check the log's `refused a request` reason. Use a Unix socket if Rex.app sends browser headers on TCP. |
