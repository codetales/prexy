# Security

## Reporting a vulnerability

Report vulnerabilities using GitHub's private reporting form.
[Report a vulnerability](https://github.com/codetales/prexy/security/advisories/new)

A useful report says:

- which version or commit you tested (`prexy version`),
- the relevant part of your configuration, with names and addresses removed,
- what a server or local process has to do, step by step, and
- what happened that Prexy should have prevented.

You should get a reply within a week. If the report is confirmed, we fix it,
publish a release and a GitHub security advisory, and credit you unless you'd
rather not be named. We ask that you keep the details private until the
release is out.

## What is in scope

Prexy stands between your Rex client and Rex servers you don't trust. The
adversary it is built for is a hostile upstream server: one that sends any
messages it likes, in any order. [docs/security.md](docs/security.md)
describes what Prexy protects against and what it doesn't.
[docs/invariants.md](docs/invariants.md) lists the authorization
invariants the code is meant to keep. A way to break one of those
invariants is a vulnerability.

In scope:

- An upstream server making the client act in a way its `permissions` don't
  allow, or acting on another server's sessions.
- An upstream server reaching the client by a path that skips Prexy's checks.
- A server without the `ssh-agent` permission getting your SSH agent to sign.
- A server opening a URL or file that its `open` policy doesn't allow.
- An upstream server getting a message to the client that Prexy did not
  check, for example through JSON that Prexy and the client read differently.
- A web page, or another machine on the network, using a loopback TCP listener.
- Another local user connecting to a Unix socket listener.
- A crash or hang of Prexy that an upstream server can trigger, or memory,
  log or process use that it can grow past Prexy's documented limits.

Out of scope:

- The accepted risks and known gaps that docs/security.md lists. Among
  them are access to a TCP listener by local processes and the limits of
  checking a session ID against the requesting server's own session list.
- What a permission grants once you have given it to an upstream.
- Vulnerabilities in Rex itself, the client or the server. Report those to
  Rex's developers.
- Attacks that need your user account or root on the machine that runs Prexy.

## Supported versions

Only the latest release gets security fixes.
