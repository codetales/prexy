# Configuration and running

`~/.config/prexy/config.toml` (under `$XDG_CONFIG_HOME` if that is set), or
`--config PATH`. The file is a list of `[[upstream]]` tables, at least one.
Unknown keys are an error.

| Key | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Identifies the upstream in logs and refusal messages. Unique. |
| `listen` | yes | Where Rex.app connects: a Unix socket path or a loopback address with a fixed port. Unique. See [Listeners](#listeners). |
| `ssh` | one of the five | `{ host = "…" }`: the server is on an SSH host. Also takes `rex_path` and `socat_path`. See [SSH hosts, sandboxes and containers](#ssh-hosts-sandboxes-and-containers). |
| `sbx` | one of the five | `{ sandbox = "…" }`: the server is in an sbx sandbox. Also takes `rex_path` and `socat_path`. See [SSH hosts, sandboxes and containers](#ssh-hosts-sandboxes-and-containers). |
| `docker` | one of the five | `{ container = "…" }`: the server is in a Docker container. Also takes `user`, `rex_path` and `socat_path`. See [SSH hosts, sandboxes and containers](#ssh-hosts-sandboxes-and-containers). |
| `command` | one of the five | A program and its arguments whose stdin and stdout carry one connection to the server. See [Your own command](#your-own-command). |
| `endpoint` | one of the five | The server's address: `http://host:port`, `https://host:port` or `unix:///path`. |
| `socket` | no | With `ssh`, `sbx` or `docker`: the server's Unix socket on its machine. Default: prexy asks the `rex` there. |
| `permissions` | no | What the upstream may do: `"session.select"`, `"ssh-agent"`. Empty or missing denies everything. |
| `ssh_agent_socket` | no | The agent to forward with `ssh-agent`: an absolute path, or one starting with `~/`. Default: prexy's own `SSH_AUTH_SOCK`. Needs the `ssh-agent` permission. |
| `may_be_offline` | no | `true` lets the other upstreams' `session.select` proceed while this one can't be reached. Default `false`. See [What `session.select` requires](how-it-works.md#what-sessionselect-requires). |

```toml
# Preferred: an SSH host, a sandbox or a container. prexy runs `ssh`, `sbx`
# or `docker` to reach the server's Unix socket, so the server needs no
# network listener at all.
[[upstream]]
name = "Devbox"                        # shown in logs and refusals
listen = "~/.prexy/devbox.sock"        # a Unix socket: only your user can connect
ssh = { host = "devbox" }              # a Host from ~/.ssh/config
permissions = ["session.select"]       # empty or missing: deny everything
may_be_offline = true                  # often off: don't block the others meanwhile

[[upstream]]
name = "Sandbox"
listen = "~/.prexy/sandbox.sock"
sbx = { sandbox = "dev" }
permissions = ["session.select"]

[[upstream]]
name = "Web"
listen = "~/.prexy/web.sock"
docker = { container = "web-1", user = "dev" }   # user: who runs the Rex server there

# Or a command of your own, whose stdin and stdout carry the connection.
[[upstream]]
name = "Pod"
listen = "~/.prexy/pod.sock"
command = ["kubectl", "exec", "-i", "dev-0", "--", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]

# Or an address: http://host:port, https://host:port or unix:///path.
[[upstream]]
name = "Lab"
listen = "~/.prexy/lab.sock"
endpoint = "http://lab.local:7297"
```

prexy reads the configuration once, at start. After a change, run
`prexy start` to restart the service.

### Listeners

`listen` is where Rex.app connects. It takes one of two forms:

- **A Unix socket path** (`~/.prexy/devbox.sock`, `/abs/path` or
  `unix:///abs/path`). Rex.app takes the socket's absolute path as the host
  endpoint. prexy creates the directory as `0700` if it is missing and the
  socket as `0600`, so only your user can connect. Prefer this: no port is
  open at all.
  - If the directory exists and other users can write to it, prexy warns at
    startup: they could put a socket of their own in its place.
  - The path can be at most 103 bytes long.
  - A socket left behind by a crash is replaced.
  - A socket that still answers means another prexy is running, and prexy
    stops with an error.
  - The socket is removed when prexy exits. Rex.app checks that the path
    exists when you add the host, so start prexy first.
- **A loopback address** (`127.0.0.1:47311`, `[::1]:47311` or
  `localhost:47311`). Rex.app takes `http://127.0.0.1:47311` as the endpoint.
  A TCP listener needs more trust than a socket: **every local user and
  process can connect to it** and reach that server through prexy as you do.
  prexy logs a warning for each TCP listener when it starts. Use one only on
  a machine where you trust everything that runs. Against web pages, prexy
  refuses on a TCP listener:
  - a request whose `Host` header is not a loopback address (DNS rebinding),
    with 403;
  - a request that carries `Origin` or any `Sec-Fetch-*` header, which only
    browsers send, with 403, on every path and before the server is
    contacted.

On both kinds of listener prexy serves only `GET` and `HEAD`, removes cookies
in both directions, relays none of the server's response headers, never
relays a redirect (the request fails with 502), and marks every HTTP response
as inert for a browser (`X-Content-Type-Options: nosniff`, a sandboxing
`Content-Security-Policy`, `Cross-Origin-Resource-Policy: same-origin`,
`Cache-Control: no-store`). The protocol switch that starts a data stream
carries only the WebSocket handshake headers.

### SSH hosts, sandboxes and containers

With `ssh`, `sbx` or `docker` you name the host, the sandbox or the
container, and prexy builds the command. For "Sandbox" above, each connection is:

```sh
sbx exec dev socat STDIO UNIX-CONNECT:/run/user/1000/rex/server.sock
```

- **What the server's machine needs:** `socat` and `rex`. Both must run as
  the user who owns the Rex socket, which is mode `0600`.
- **Where the two programs are:** by default prexy runs them by name, so
  they must be on the `PATH` that a command run through `ssh`, `sbx exec`
  or `docker exec` gets. That `PATH` is often shorter than a terminal's; Homebrew's
  directory, for one, is usually missing over `ssh`. Give their paths
  otherwise:

  ```toml
  ssh = { host = "devbox", rex_path = "/opt/homebrew/bin/rex", socat_path = "/opt/homebrew/bin/socat" }
  ```

  The paths take the same characters as the socket, below.
- **The socket:** prexy asks for it once, with
  `rex --autostart=false whoami --json` run the same way, and asks again
  after a connection to it fails. The answer comes from the server, so prexy
  accepts only an absolute path of letters, digits and `. _ + @ - /`.
  - Set `socket = "/run/user/1000/rex/server.sock"` to skip the question.
    To find the path, run `rex whoami --json | grep endpoint` on the
    server's machine.
- **What runs:** prexy logs the whole command each time it has found the
  socket (`found the server's socket`), and logs the part before `socat`
  when it starts.
- **`ssh`:** see [SSH hosts](#ssh-hosts) below.
- **`docker`:** `container` is a name or ID, as `docker exec` takes it.
  prexy runs `docker exec -i`, with `--user` if you set `user`.
  - Set `user` to the user who runs the Rex server in the container. Without
    it the command runs as the container's own user, which is often root,
    and root's `rex` looks for root's server.
  - `docker` uses prexy's environment, so a `DOCKER_HOST` or `DOCKER_CONTEXT`
    that is set only in your shell doesn't apply under launchd.

What [Your own command](#your-own-command) says about connection cost and
the old door applies here too.

### SSH hosts

`host` is what you would give `ssh`: a `Host` from `~/.ssh/config`, a host
name or `user@host`. Don't add the host to Rex.app as `ssh://…`: Rex.app
would then connect directly, past prexy.

- **No prompts:** prexy runs without a terminal, so `ssh` can't ask for a
  password, a passphrase or host-key confirmation. Set the host up in
  `~/.ssh/config` so that it logs in without asking, and connect once by
  hand (`ssh devbox true`) to accept the host key and unlock the key.
- **`rex` and `socat`:** `ssh devbox which rex socat` should find both. If
  `rex` or `socat` is not on the `PATH` on the host, set `rex_path` or
  `socat_path`.
- **What prexy adds:** for each connection prexy runs `ssh` with the options
  below, then the host, then the bridge to the socket. They override the
  same options in `~/.ssh/config`. Everything else, such as the port, the
  user, the key and a jump host, comes from `~/.ssh/config`.

  | Option | Why |
  | --- | --- |
  | `-T` | No terminal is needed. |
  | `BatchMode=yes` | A prompt becomes an error in prexy's log instead of a hang. |
  | `ConnectTimeout=10` | A host that doesn't answer fails after 10 seconds. |
  | `ControlMaster=auto`, `ControlPath=~/.prexy/ssh/%C`, `ControlPersist=10m` | One shared SSH connection. |

- **The shared connection:** Rex.app opens one connection per visible
  terminal. The first one logs in and leaves a master connection in the
  background, and the others run over it, so opening a terminal doesn't
  take as long as `ssh devbox` does.
  - The master stays for 10 minutes after its last connection closes, for
    example across a prexy restart. To stop it by hand, run
    `ssh -o ControlPath=~/.prexy/ssh/%C -O exit devbox`.
  - macOS limits socket paths to 103 bytes. With a very long home directory
    `ssh` fails with "ControlPath too long"; use a `command` upstream with
    a shorter path then.
- **If it doesn't connect:** prexy's log (`~/Library/Logs/prexy.log`) shows
  SSH's own message, such as `Permission denied (publickey)`.
- **If new terminals open slowly:**
  `ssh -o ControlPath=~/.prexy/ssh/%C -O check devbox` should say
  `Master running` while Rex.app is connected. If it does, the remote login
  shell's startup files (`.zshenv`, `.bashrc` before its non-interactive
  check) are the likely cost, because they run for every connection.

### Your own command

Use `command` for a server that `ssh`, `sbx` and `docker` don't reach, or when you want
another program than `socat` to bridge to the socket.

- **No shell:** prexy runs `command` directly, with no shell, once for every
  connection. That means Rex.app's control connection, one data connection per
  visible pane, and prexy's own short checks. Closing a connection ends the
  command's whole process group. The signal reaches only processes on this
  machine. The bridge on the server's machine ends because its stdin
  closes, which `socat` notices; a program that ignores its stdin would
  stay behind there. If the command fails, Rex.app gets an HTTP 502
  and prexy logs the command's stderr.
- **Socket access:** `socat` (or any program that joins stdin and stdout to the
  socket) must run as the user who owns the Rex socket. The socket is mode
  `0600`.
- **Connection cost:** every new connection pays the command's start-up time,
  so every terminal Rex.app opens pays it too. To see what one connection
  costs, time a no-op: `time sbx exec dev true` or `time ssh devbox true`.
  With `ssh = …`, prexy shares one SSH connection, so only the first
  connection pays for the login.
- **Close the old door:** once a server is reached through a command, start
  its Rex server without `--extra-listen …` and `--allow-anonymous`, and stop
  publishing its port. Otherwise anything that can reach that port bypasses
  prexy, and gets full access.

### SSH agent forwarding

The `"ssh-agent"` permission forwards your SSH agent into **every session**
of that host, including new ones, for as long as prexy runs. `git push` and
`ssh` in those terminals can then use your keys. Hosts without the
permission never see your agent.

```toml
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "devbox" }
permissions = ["session.select", "ssh-agent"]
# ssh_agent_socket = "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"   # default: SSH_AUTH_SOCK
```

**How it works.** For each session, prexy runs Rex's own
`rex forward ssh-agent -s <session>` through its own listener, and restarts it
if it exits. It needs the `rex` CLI on the `PATH` that `prexy setup`
recorded; without it prexy logs an error and forwards nothing. Rex points
`SSH_AUTH_SOCK` in each terminal of the session at the forward. Agent requests
come back to your Mac, where your agent signs; keys never leave the Mac.

**What prexy checks:**

- **Which forwards are allowed:** only SSH agent tunnels created through
  prexy, by the client that created them or took them over, on hosts with the
  permission. A client takes a tunnel over by claiming it by name with
  `session.own_block`, as `rex forward ssh-agent` does after a long
  connection drop; the server saying so is not enough. Other tunnels stay
  blocked: `rex forward -R`, tunnels created by the server, and requests
  sent to Rex.app. A block that was created as something else never counts
  as an agent tunnel.
- **Hosts without the permission:** `rex forward ssh-agent` fails at once
  with "prexy does not permit host … to use your SSH agent".
- **Your local agent path:** removed before it reaches the host.
- **Starting by hand:** you can still run `rex -S Devbox forward ssh-agent`
  yourself on a permitted host. Rex allows one forward per session and the
  newest wins, so a hand-started forward replaces prexy's until prexy restarts
  its own.

**Limits.** The host names its sessions, so prexy bounds what they make your
Mac run: at most 32 forwarders per host. Sessions beyond that wait for a
free slot. Hosts don't share slots, so the most prexy runs is 32 for each
host with the permission. A host with more than 1024 sessions gets no
automatic forwarding. [Limits](limits.md) has the rest.

**Exposure.** This is `ssh -A`, made permanent. While prexy runs and the host
is reachable, any process running as the host's Rex account, or as root, can
have your agent sign: pushing or logging in as you. It can't copy your keys.
To limit that:

- Load keys with confirmation (`ssh-add -c` plus an askpass program, or an
  agent that asks, such as 1Password or Secretive).
- Or point `ssh_agent_socket` at a separate agent that holds only the keys
  this host needs.

## Running prexy

### As a macOS service (recommended)

```sh
prexy setup     # install the LaunchAgent and start it; again after moving the binary or config
prexy status    # running (pid …), and where the log is
prexy stop      # stop it until `prexy start` or the next login
prexy start     # start it again, or restart it
```

- **What `setup` installs:** `~/Library/LaunchAgents/local.prexy.plist`. It
  runs `prexy run --config <absolute path>` at login, logs to
  `~/Library/Logs/prexy.log`, and restarts prexy if it crashes or exits
  with an error, as it does when one of its listeners fails.
- **`--config`:** `setup` takes `--config PATH`, checks that the
  configuration is valid, and prints the endpoint to give Rex.app for each
  host.
- **PATH:** `setup` records your current `PATH` in the LaunchAgent, because
  launchd starts programs with a minimal one. That lets prexy find `sbx`,
  `ssh`, `docker` and the program of a `command`. Run `prexy setup` again if those move.
- **Homebrew:** `setup` records the path that survives upgrades
  (`…/opt/prexy/bin/prexy`), so after `brew upgrade prexy` a `prexy start` is
  enough.
- **Uninstalling:** run `prexy stop`, then delete the plist.

### In the foreground

```sh
prexy run --config ~/.config/prexy/config.toml     # -v for debug logs
```

On Linux, run this under your init system.

### Stopping and restarting

When prexy stops, it drops every client and server connection without a
WebSocket close frame, and waits up to 5 seconds for them to end. The server
then keeps the client's state for a reconnect, and Rex.app sees a lost
connection, as it would if prexy had crashed.
