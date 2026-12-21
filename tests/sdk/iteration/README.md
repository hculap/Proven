# Installed iteration observations

This independent operator exercise covers the windows in
[the iteration scope](../../../docs/POC-ITERATION-SCOPE.md). It neither
issues a grant nor verifies a release signature. Use an externally
authenticated installation, controls and collector in a clean, disposable
GitHub hosted Linux x86-64-v3 guest. Keep the signed package, source,
operator, host, workflow, original artifact and job identities. Review
and rehash every raw input before replaying. An engineering run can
identify a defect. Release credit requires the complete signed run,
trusted replay, independent review and enforcement.

## Scenarios

Each suite begins from empty writable state and uses one cold baseline.
Every subsequent save is timed once in order, even after a slow case.
Every warm edit, actionable failure and repair has to pass independently.

| Suite | Operation | Warm limit | End of measured window |
| --- | --- | --- | --- |
| `endpoint` | `proven dev` | LAT01, below 3 s | First verified changed Hello response |
| `domain` | `proven dev` | LAT02, below 10 s | First verified changed business response |
| `prove` | `proven prove --strict` | LAT03, below 10 s | Full proof and published executable |
| `build` | `proven build --strict` | LAT04, below 10 s | Full proof and published executable |
| `background` | `proven prove --background` | LAT04, below 10 s | Terminal `PROVED` and active published executable |

All commands use `--app /work/guest/my-api --json` from the stable parent
`/work/guest`. Background status calls use `proven prove --status JOB`
with the same options. The observer waits for actual completion, with
no sleep or timeout adjustment to the measured window. It retains all
intermediate polls. After each successful strict command, the observer
also runs that exact binary and checks its responses separately. This
additional check is mandatory and outside the command window.

The Hello baseline is the reviewed edited greeting. The next save restores
the original greeting. The third save uses the edited version with its
one reviewed proof hole. Repair restores the exact reviewed proof. This
order permits the approved failure and changes the answer from the last
successful service on each reload. The observer reconstructs the existing
[Hello control](../../../toolchain/cli/hello-control.json) digest from the
actual inputs. Repair may recreate the original ELF bytes. It still
requires a new run, distinct child, executed verdict and fresh publication.

The other four suites each start fresh with the same admission service.
The [approved intent](../../../docs/reviews/iteration-intent.md) fixes a
stateless GET `/admit/{units}` over 1–100 inclusive. A valid call returns
the boolean `allowed` for the supplied number at or below the current
limit. The [external expectations](domain.py) are independent of the
application, its generated code and the embedded tests.

| Save | Limit | First live observation | Additional discriminator |
| --- | ---: | --- | --- |
| Baseline | 4 | 5 gives false | 4 gives true |
| Edited | 6 | 5 changes to true | 6 gives true and 7 gives false |
| Broken | 8 | No listener or new publication | Named hole in the reviewed proof |
| Repair | 8 | 7 changes to true | 8 gives true and 9 gives false |

For each successful view the service answers all 100 valid arguments
on separate connections. There are also 12 invalid-input probes, four
unrouted paths, one wrong method with an `Allow: GET` check, one GET
with a body and one download of the exact reviewed OpenAPI document.
The first response ends the measured dev window only after the new
identity and discriminating answer are checked. The remaining requests
run before the next save. A wrong answer fails the exercise even after
the measured interval. On strict commands all HTTP checks occur after
verified completion. HTTP observations test bytes and behavior. They
cannot prove that malformed requests never call the handler.

The signed SDK carries the [three source trees](../../iteration-domain/)
under `share/validation/iteration/{baseline,edited,repair}/`. Each
successful edit changes the handler, specification, witnesses and unit
test together. The complete file map for each reviewed tree is pinned
independently. The broken save uses the repair review and changes only
the exact recorded `initial-returns-clause-examples` proof line. A new
or revised vector needs independent review before its pin can change.

The installed reviews, claims, references and checks use the respective
`share/{reviews,claims,references,checks}/iteration-VIEW.json` paths.
The application and publication are `admission`. The `admit` binding
requires a single `WithinLimit` claim on `admission::admit`. Its clause
`limit` binds `Within` to the input and result, with a unique anchor
`abbrev pub Within :` in the same vector's `specs/Contract.antt`.
The SDK roster names `response` (unit), `iteration` (15 HTTP probes)
and `mutation`. Checking a roster or the syntax of an example gives
no execution credit. Keep the approved SDK and independent action
review separate from the guest. The original pinned compiler remains
required. Any additional persistent process also needs independent
trust review and an action reader that accepts its actual records.

Every rejection must show the expected named `OPEN_GOAL`, exit 4,
authorized location, facts and corrective action. Its source line and
generated location must match the submitted term and raw verifier log.
There must be no new verdict, publication, active pointer or listener.
The independent audit also checks the actual failure action. A startup
failure, policy denial, infrastructure error, missing artifact or
incomplete response is an unsuccessful observation.

## Reviewed inputs

The inputs are separate immutable files. Use this command from the
trusted operator checkout for the guest script identity.

```bash
python3 -IBS tests/sdk/iteration/audit.py --oracle-sha256
```

The SHA-256 covers the compact sorted UTF-8 JSON object mapping the
installed observer script basenames to the lowercase SHA-256 of their
exact bytes. There is no final newline in this object. The controller
must also authenticate the wrapper, offline reader and dependencies
as part of the trusted source.

`CONTROLS/plan.json` contains exactly these keys.

- `format` equals `proven.iteration.v1`.
- `session` is a common external session label.
- `revision`, `sdkLockSha256`, `cliSha256` and `oracleSha256` pin the
  immutable input source, lock, installed CLI and observation scripts.
- `projects` contains `endpoint` and `domain`. Each contains `project`,
  `publication` and `snapshots`. Each snapshot in `baseline`, `edited`,
  `broken`, `repair` contains `files`, `rules` and `authoritySha256`.
  `files` is the complete relative path to SHA-256 map of the input tree
  at `CONTROLS/PROJECT_KEY/VIEW/`. The `rules` path is relative to
  `/sdk/share` and registered in the signed `projects.json`.
  `authoritySha256` must be null. Only implicit installed policy applies.

A partial operator pilot may omit the unused project. The complete
qualification requires both, with one common pin for all five suites.
The plan pin is SHA-256 of exact file bytes including any final newline.
The input snapshots must contain only approved source files. They cannot
contain prior runs, executables, hidden build state or symlinks.

## Operator commands

Run each suite separately. Supply disjoint, absolute local paths, all
outside `/mnt`. Create a completely fresh `STATE` containing only an empty
`tmp` directory and an empty `RESULT`. Use the original externally
reviewed plan SHA-256, never one taken uncritically from an archive.

```bash
bash tests/sdk/iteration/guest.sh "$SDK" "$CONTROLS" "$STATE" "$RESULT" "$SUITE" "$PLAN_SHA256"
```

The wrapper uses the operator's dedicated host permissions only for
disposable namespaces, read-only mounts, local loopback and an empty
chroot. All project operations run unprivileged with no network beyond
loopback. There is no system Python in the CLI path. The observation
script uses a separate interpreter under `/operator`. No project scripts
or generated clients enter the reader.

Keep the following material inside the authenticated archive.

- The original `plan.json`, all four snapshots per project, SDK lock,
  authenticated release manifest and acquisition records.
- `RESULT` in full. This includes `session.json`, `documents/`,
  `events.jsonl`, exact process and HTTP frames, per-view window files
  and `measured.json` on completion. Retain all failures and partial
  records, including `failure.log`.
- `STATE/guest/{my-api,previous}` including every run's original source,
  generated inputs, logs, actions, checker records, products, publications
  and diagnostics. Keep `STATE/guest/cache/proven/KEY/development`
  and the finalized, non-reusable checker and background entries.
  Do not export private pending challenges or mutable operator state.
- The guest exit and transport records including checkout, controller,
  operator pins, runner image and signed archive identity.

Independently replay data only, from the trusted source.

```bash
python3 -IBS tests/sdk/iteration/audit.py \
  --controls "$CONTROLS" --state "$STATE" --out "$RESULT" \
  --sdk-lock "$LOCK" --plan-sha256 "$PLAN_SHA256" --suite "$SUITE" \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256"
```

The optional `all` selector uses individual `STATE/SUITE` and
`RESULT/SUITE` subtrees. Engineering replay alone may omit *both*
manifest arguments. A null manifest digest disqualifies release.
Exit 0 reports observations within the ceilings, 5 retains every
completed slow window and 6 reports incomplete evidence or an ambiguous
boundary. Any nonzero exit, missing expected output or inconsistent
provenance blocks the corresponding requirement.

## Clock and recheck

The external guest observer uses one monotonic nanosecond clock. It
measures setup and the cold invocation separately. Before each timed
edit, it stages just the reviewed source snapshot outside the watched
tree. One Linux `renameat2(RENAME_EXCHANGE)` commits the complete directory.
The first clock reading after the syscall is `startNs`. Returning the
unchanged earlier `out/` to its place, launching commands, waiting for the
watcher or worker, and checking the qualifying result are charged to the
window. The observer also records a conservative `upperNs` duration from
the pre-syscall reading. A possible overrun during observer descheduling
cannot produce a passing window.

The first positive response comes from the independently identified
loopback child with a matching path, executable digest and process
ancestry before and after the request. Each timed request has a matching
request on the last good server with a different answer. Additional
boundary probes and the exact installed OpenAPI reference are checked
before the next save. A frozen status message, previous listener or
bare cached proof cannot establish success.

The reader replays the fixed scenario over the raw events and checks the
physical files. It reconstructs source and generated input hashes, the
independent property and operation graph, requested checker actions and
consumed responses. It matches the actual full compiler graph, action
inputs and outputs, theorem result, bindings, verdict bytes and
publication. The background diagnostic pass is separately checked and
is never credited as a positive full proof. The controller must re-run
this reader over authenticated raw bytes. Self-reported timings or a
copied JSON summary alone cannot justify a decision.

Each summary includes the exact hashes of the command inputs, state,
non-project dependency map, action replay and wire evidence. A successful
window also binds the byte hash of `bin/publication.json` and the matching
verdict and ELF digests. The service PID refers to the watched child
inside a timed dev window. The separate post-command smoke process is
recorded in `measured.json`. All object hashes use compact sorted UTF-8
JSON without a final newline unless a verifier struct explicitly defines
ordered fields. File hashes always cover the original bytes.

Local controls are inert and do not provide installed measurements.

```bash
python3 -IBS tests/sdk/iteration/test_offline.py -v
python3 -IBS tests/sdk/iteration/test_domain.py -v
bash -n tests/sdk/iteration/guest.sh
```
