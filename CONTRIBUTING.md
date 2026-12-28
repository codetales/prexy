# Contributing

Bug reports and pull requests are welcome. For a vulnerability, follow
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Working on Prexy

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

Before you open a pull request, run `mise run lint` and `mise run test`.

## Changing what Prexy lets through

- Read the [authorization invariants](docs/security.md#authorization-invariants)
  first. A new permission, or a change to the relay, has to keep them.
- A change to what Prexy lets through needs a test that shows the refusal.
- A check makes its lookups with the context `Decide` gives it. A decision
  that runs out of time is a refusal, and so is reaching any other limit.
- A log line whose frequency an upstream decides goes through a log limiter
  (`warn` and `note` in `internal/proxy/relay.go`), or says in a comment
  what bounds it.
- Protocol fixtures live in a directory named after the API revision,
  `internal/proxy/testdata/rev31/`.
- To move Prexy to a newer Rex API revision, follow
  [docs/protocol-upgrade.md](docs/protocol-upgrade.md).
- Behaviour that only the real Rex.app can show is checked by hand, with
  [docs/manual-checklist.md](docs/manual-checklist.md). Run the steps your
  change touches, and all of them after upgrading Rex.

## Fuzzing

`internal/proxy/fuzz_test.go` has six fuzz targets for what Prexy reads from
an upstream: `FuzzStrictJSON`, `FuzzClassifyEvent`, `FuzzFilterActionResult`,
`FuzzFromServer`, `FuzzSessionSelectArgs` and `FuzzSeqMap`. `go test` runs
their seeds as ordinary tests. To fuzz one:

```sh
go test -fuzz=FuzzFromServer -fuzztime=30s ./internal/proxy
```

Go fuzzes one target per run. If it finds a failing input, it writes it to
`internal/proxy/testdata/fuzz/`; commit that file with the fix.

## Releasing

1. Tag the commit on `main`: `git tag v1.2.3 && git push origin v1.2.3`.
2. The Release workflow runs the CI jobs, publishes the archives with
   GoReleaser, attests them, and pushes `Formula/prexy.rb` to
   `codetales/homebrew-tap`.

The formula comes from `packaging/homebrew/prexy.rb`. Edit it there, not in
the tap.
