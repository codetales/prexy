# Contributing

Bug reports and pull requests are welcome. For a vulnerability, follow
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Working on prexy

The tools are pinned with [mise](https://mise.jdx.dev):

```sh
mise install
mise run build              # bin/prexy for this machine
mise run test               # go test -race ./...
mise run lint               # gofmt, go vet, actionlint
mise run vuln               # govulncheck
mise run release-snapshot   # all release archives and the formula, in dist/
```

The integration tests start real Rex servers. They need the `rex` binary on
`PATH`, or its path in `PREXY_TEST_REX`, and are skipped without it. CI runs
them on Linux.

Before you open a pull request, run `mise run lint` and `mise run test`. A
change to what prexy lets through needs a test that shows the refusal.

## Releasing

1. Tag the commit on `main`: `git tag v1.2.3 && git push origin v1.2.3`.
2. The Release workflow runs the CI jobs, publishes the archives with
   GoReleaser, attests them, and pushes `Formula/prexy.rb` to
   `codetales/homebrew-tap`.

The formula comes from `packaging/homebrew/prexy.rb`. Edit it there, not in
the tap.
