# SSH hosts

Reach a host over SSH with a `command` upstream. Don't add it to Rex.app as
`ssh://…`: Rex.app would then connect directly, past prexy.

## Setup

1. **On the host:** install `socat`, and find the Rex socket with
   `rex whoami --json | grep endpoint`.
2. **In `~/.ssh/config` on the Mac:** set up the host so it logs in without
   prompting, and turn on connection sharing.

   ```
   Host devbox
       HostName devbox.example.com
       IdentityFile ~/.ssh/id_ed25519
       UseKeychain yes
       AddKeysToAgent yes
       ControlMaster auto
       ControlPath ~/.ssh/cm-%C
       ControlPersist 10m
   ```

   - **No prompts:** prexy runs without a terminal, so `ssh` can't ask for a
     password, a passphrase or host-key confirmation.
   - **Sharing:** Rex.app opens one connection per visible terminal. Without
     sharing, each one does a full SSH handshake, and opening a terminal takes
     as long as `ssh devbox` does. With sharing, the first connection starts a
     background master, and the others run over it as cheap channels.
     - `ControlPath` names the master's socket. Keep it short: macOS limits
       socket paths to 103 bytes.
     - `ControlPersist 10m` keeps the master alive for 10 minutes after its
       last connection closes, for example across a prexy restart or a short
       disconnect. While Rex.app is connected, the master is in use and never
       times out. `ControlPersist yes` keeps it until it is stopped, and
       `ssh -O exit devbox` stops it.
3. **Connect once by hand** to accept the host key and unlock the key:
   `ssh devbox true`.
4. **Add the upstream** to prexy's config. `BatchMode=yes` turns a prompt
   into a clear error in prexy's log instead of a hang.

   ```toml
   [[upstream]]
   name = "Devbox"
   listen = "~/.prexy/devbox.sock"
   command = ["ssh", "-o", "BatchMode=yes", "devbox", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
   permissions = ["session.select"]
   ```

   If the host is often off or out of reach, consider `may_be_offline = true`
   so that it doesn't block `session.select` on your other hosts. The
   [How prexy works](how-it-works.md#what-sessionselect-requires) says what
   that costs.
5. **Reload and point Rex.app at it:** run `prexy start` to restart with the
   new config, then add the host in Rex.app with the socket path.

Once the host is reached this way, start its Rex server without
`--extra-listen …` and `--allow-anonymous`, and stop publishing its port.
Otherwise anything that can reach that port bypasses prexy.

## If new terminals open slowly

- **Check the settings SSH applies:** `ssh -G devbox | grep -i '^control'`
  should show `controlmaster auto` and your path. `none`/`false` means the
  `Host` pattern doesn't match the name in `command`.
  - Match the name exactly.
  - SSH uses the *first* value it finds, so a `Host *` block above yours can
    switch sharing off.
- **Check that the master is up:** while Rex.app is connected,
  `ssh -O check devbox` should say `Master running`. "No ControlPath
  specified" means sharing isn't configured for that name.
- **Check the remaining cost:** time `ssh devbox true` with the master up.
  - **Hundreds of milliseconds:** the remote login shell's startup files
    (`.zshenv`, `.bashrc` before its non-interactive check) are slow, because
    they run for every connection.
- **Read prexy's log** (`~/Library/Logs/prexy.log`). Failures show SSH's own
  message, such as `Permission denied (publickey)`.

## SSH agent forwarding

To use your SSH keys in the host's terminals, see
[SSH agent forwarding](configuration.md#ssh-agent-forwarding).
