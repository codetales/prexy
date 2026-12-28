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
`PATH`, or its path in `PREXY_TEST_REX`, and are skipped without it. The
command, sbx, and Docker integration tests also need `socat`. The sbx and
Docker tests use stand-ins for those CLIs. CI runs Rex integration tests
on Linux.

Before you open a pull request, run `mise run lint` and `mise run test`.

## Changing what Prexy lets through

- Read the [authorization invariants](docs/invariants.md) first. A new
  permission, or a change to the relay, has to keep them.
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
  change touches, and all of them after upgrading Rex. Record the results
  in [docs/compatibility.md](docs/compatibility.md).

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

Set up once, before the first release:

- Enable private vulnerability reporting for `codetales/prexy` in the
  repository settings so the reporting link in [SECURITY.md](SECURITY.md)
  works.
- Add the `HOMEBREW_TAP_TOKEN` Actions secret with Contents read and write
  access to `codetales/homebrew-tap`.

For each release:

1. Run `mise run release-check` and `mise run release-snapshot` on the
   release commit. Check the archive contents and run
   `ruby -c dist/prexy.rb` to validate the generated formula.
2. Work through [the Rex.app checklist](docs/manual-checklist.md) on a
   Mac with a build of the release commit, and record the results in
   [docs/compatibility.md](docs/compatibility.md). To check the published
   archives the same way, tag a release candidate first: a tag like
   `v1.2.3-rc.1` publishes a GitHub prerelease and skips the tap update.
3. Tag the release commit on `main` and push that tag. For example,
   use `git tag v1.2.3` followed by `git push origin v1.2.3`.
4. Check the Release workflow and the published archives. GoReleaser
   publishes after CI passes, with release notes made from the commit
   subjects since the last tag. The workflow then attests the archives
   and updates `Formula/prexy.rb` in `codetales/homebrew-tap`.
5. Install from Homebrew, run `prexy version` to check that it reports
   the expected release, and run the checklist's installation steps.

The formula comes from `packaging/homebrew/prexy.rb`. Edit it there, not in
the tap.
