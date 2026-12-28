# Moving to a newer Rex API revision

Prexy supports exactly one revision of Rex's control API, `rex.APIRevision`
in `internal/rex/dial.go`, currently 31. It lowers the client's `hello` to
that revision and closes any connection whose `welcome` settles on another.
Every allow list and every message shape in Prexy was written for that
revision.

A newer Rex.app or server needs no change in Prexy while it still speaks
revision 31. Move Prexy to a newer revision only when you need something the
newer one has, or when Rex drops 31. This is the list to work through. The
aim at every step: nothing new reaches the client until someone has read
what it does.

## 1. Read what changed

- [ ] Fetch `/llms.txt` from a server of the old version and from one of the
      new version, and diff them. Read the whole diff, not only the parts
      about client actions.
- [ ] List every new or changed item of these kinds:
  - message types (today: `welcome`, `response`, `event`);
  - event types, session-event types and block-event types;
  - fields of the `hello` and the `welcome`;
  - anything that makes a client act, connect somewhere, or call another
    server;
  - the methods Prexy calls or inspects itself: `session.list`,
    `session.attach_all`, `session.view`, `session.list_blocks`,
    `session.new_block`, `session.own_block`, `client.action`,
    `client.perform`, `client.reply`;
  - how `seq` is assigned and how a client resumes;
  - the format of session, window, block and client IDs;
  - the HTTP paths a client uses.

## 2. Review the code against the diff

| Where | What to check |
| --- | --- |
| `internal/proxy/events.go` | The three allow lists: `forwardServerEvents`, `forwardSessionEvents`, `forwardBlockEvents`. Add a new event only after reading what a client does with it. An event that makes the client act needs a rule of its own, not a place on a list. Check that the events already listed still mean the same. |
| `internal/proxy/handshake.go` | `welcomeMessage` lists every welcome field that is passed on. A new field is dropped until it is added. A field that points the client somewhere else, as `carriers` does, stays out. Check `rewriteHello` against new `hello` fields. |
| `internal/proxy/actions.go` | The shape of `client_perform_requested` (`performEvent`) and of `client_call_requested`, and of the `client.reply` request Prexy sends. A field added to the perform event is dropped from allowed requests until it is added to `performEvent`. |
| `internal/proxy/responses.go` | The shape of a `client.action` result (`actionResult`) and of a queued action (`queuedAction`). Look for any other response that can carry client actions. |
| `internal/proxy/requests.go` | The fields removed from the client's `client.action` (`servers`, `server`), and which request methods need their response checked. |
| `internal/proxy/tunnels.go` | How an SSH agent tunnel is recognized (`session.new_block` with flavor `com.superlogical.tunnel.listen` and `options.ssh_agent`), `options.client_target`, and the shapes of `connection_requested` and `block_owner_changed`. |
| `internal/proxy/relay.go` | `serverMessage` lists the envelope fields that are passed on. A new envelope field is dropped until it is added. |
| `internal/proxy/seq.go` | The assumptions in the file comment: events are numbered upwards on each connection, a response carries the `seq` of the last event queued, and resuming uses a token, not a `seq`. |
| `internal/proxy/inspect.go`, `internal/proxy/agent.go` | The result shapes of Prexy's own queries and the `session_created`/`session_destroyed` events the SSH agent watcher follows. |
| `internal/proxy/policy.go` | The refusal codes, `checkID`, and the arguments of every action in the `actions` table. |
| `internal/proxy/open.go`, `internal/proxy/open_forward.go` | How Rex.app interprets `client.url.open` arguments and how the local `rex forward open --url-only` process reports its bound port. |
| `internal/proxy/proxy.go` | `passTypes`: the HTTP paths served and their content types. |
| `internal/rex/dial.go` | `ControlSubprotocol` and `MaxMessageBytes`. |

Keep the [authorization invariants](invariants.md) in front of you while
you do.

## 3. Change the revision

- [ ] Set `rex.APIRevision` and update the comments that name the revision
      (`grep -rn 'revision 31' internal`).
- [ ] Update the tests that spell the revision out
      (`grep -rn '31' internal --include='*_test.go'`), such as the test
      welcomes and `performEvent31`.

## 4. Fixtures and fuzz corpora

- [ ] Add a directory for the new revision next to
      `internal/proxy/testdata/rev31/`. `rexapp_actions.json` is the action
      registry Rex.app sends with `client.keymap`. Capture it from the new
      Rex.app, and point the tests at the new directory.
- [ ] Remove the old revision's directory once nothing reads it.
- [ ] Keep `internal/proxy/testdata/fuzz/`. Go requires that location, and
      the inputs in it are regression cases that must still pass.
- [ ] Add seeds for the new shapes to the targets in
      `internal/proxy/fuzz_test.go`, and run each target for a while:

  ```sh
  for t in FuzzStrictJSON FuzzClassifyEvent FuzzFilterActionResult \
           FuzzFromServer FuzzSessionSelectArgs FuzzSeqMap; do
    go test -run='^$' -fuzz="^$t\$" -fuzztime=30s ./internal/proxy || break
  done
  ```

## 5. Test against the real server

- [ ] Install the new `rex` and run `mise run test`. Make sure the
      integration tests ran and were not skipped
      (`go test -v -run Integration ./internal/proxy`).
- [ ] Update the pin in `.github/workflows/ci.yml`: `REX_VERSION` and
      `REX_SHA256`. Take both from the `Version` and `SHA256` lines of the
      amd64 package in the Packages file that the workflow's comment names.

## 6. Test against the real client

- [ ] Work through [manual-checklist.md](manual-checklist.md) with the new
      Rex.app, with `prexy run -v`.
- [ ] Read the log for `dropped unknown message` and `dropped event` lines
      you didn't cause. Each is traffic the allow lists don't know.
- [ ] Record what you saw in [compatibility.md](compatibility.md), in a
      new dated section under "Checked with Rex.app". Keep the older ones.

## 7. Documents

- [ ] Update the revision in the [README](../README.md),
      [compatibility page](compatibility.md#supported-versions),
      [configuration reference](configuration.md#troubleshooting),
      [design overview](how-it-works.md#how-messages-are-read), and
      [security model](security.md).
- [ ] This file, if a step was missing.
