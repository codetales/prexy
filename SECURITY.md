# Security

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the
[Security tab](https://github.com/codetales/prexy/security) of
`codetales/prexy` and choose **Report a vulnerability**. Please don't open a
public issue or pull request for a vulnerability.

A useful report says:

- which version or commit you tested (`prexy version`),
- the relevant part of your configuration, with names and addresses removed,
- what a server or local process has to do, step by step, and
- what happened that prexy should have prevented.

You should get a reply within a week. If the report is confirmed, we fix it,
publish a release and a GitHub security advisory, and credit you unless you'd
rather not be named. We ask that you keep the details private until the
release is out.

## What is in scope

prexy stands between your Rex client and Rex servers you don't trust. The
adversary it is built for is a hostile upstream server: one that sends any
messages it likes, in any order. [docs/threat-review.md](docs/threat-review.md)
describes what prexy protects against and what it doesn't.

In scope:

- An upstream server making the client act in a way its `permissions` don't
  allow, or acting on another server's sessions.
- An upstream server reaching the client by a path that skips prexy's checks.
- A host without the `ssh-agent` permission getting your SSH agent to sign.
- A web page, or a host on the network, using a loopback listener.
- Another local user connecting to a Unix socket listener.
- A crash or hang of prexy that an upstream server can trigger.

Out of scope:

- The known gaps that docs/threat-review.md lists.
- What a permission grants once you have given it to a host.
- Vulnerabilities in Rex itself, the client or the server. Report those to
  Rex's developers.
- Attacks that need your user account or root on the machine that runs prexy.

## Supported versions

Only the latest release gets security fixes.
