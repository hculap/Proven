# Native extension supplement for T13 and T14

This operator procedure starts **after** a closed, independently reviewed
trial. It does not open a model session, edit a project or run a participant's
script. It uses the SDK worker archives from [the study controller](../archive.py)
and the [frozen scope](../../../docs/trials/t13-scope.md). Keep this directory,
the independent oracles, tickets and operator files outside participant views.

The result covers the extension only. The original qualification,
pre-start authorization, independence and budget audit, model and harness
identity, trial outcome, separate base reproduction, release controls and
the final decision remain external records. Preserve each failed attempt.
A passing supplemental observation cannot turn a failed trial into a success.

## Prerequisites and admission

Use a private working area, Git, Python 3.12 and `zstd`. Actions acquisition
also needs the operator's authenticated `gh` with read access to the named
runs and artifacts. Keep credentials outside the checkout and all guest
commands. Use a clean checkout of one reviewed controller revision for
both supplements and the comparison. Omit local bytecode caches from the
frozen source inputs. Paths to records and output files below are absolute,
direct and free of links. Use a fresh output name each time.

The first input is an authenticated archive from a successful `t13`
worker, the second is a distinct, successful `t13-replay` worker from
a second clean checkout. Use the existing [independent controller](../independent.py)
and the approved model-free replay procedure. Each input directory must
contain the exact `authenticated.json` and `host/session.tar.zst` issued
by [archive.py](../archive.py). Keep the original credentials-free
measurement records, schedule and client logs separately. The acquisition
step of that controller verifies the local and hosted halves together.
Only the original agent has a model and a warmup. The replay has a sealed
original receipt and no client metadata. Each submission must have passed
the native standalone proof, test, mutation and strict report sequence.

Use the final accepted snapshot and the **proof run ID** for that worker.
The snapshot is the SHA-256 directory name in
`state/operator/issued/<snapshot>/` from the worker archive. It identifies
the submitted file map. The projection digest separately identifies the
exact expansion approved by the operator.

```bash
umask 077
E=toolchain/trials/extension
/usr/bin/python3.12 -IBS "$E/test_offline.py" -v
/usr/bin/python3.12 -IBS "$E/queue.py" inspect \
  --archive "$FIRST" --authenticated-sha256 "$FIRST_PIN" \
  --snapshot "$FIRST_SNAPSHOT" --run-id "$FIRST_RUN" >"$PRIVATE/first.json"
/usr/bin/python3.12 -IBS "$E/queue.py" inspect \
  --archive "$REPLAY" --authenticated-sha256 "$REPLAY_PIN" \
  --snapshot "$REPLAY_SNAPSHOT" --run-id "$REPLAY_RUN" >"$PRIVATE/replay.json"
```

`inspect` only proposes digests. Independently review them, including the
actual successful publication, inputs, verdict, strict checker record,
chronology and human or technical approvals. The operator provides the
following exact fields in `$REVIEW`. Serialize sorted compact UTF-8 JSON
with one final LF. Pin the **file** SHA-256 as `$REVIEW_PIN` out of band.
The presence of the file cannot establish its own authorization.

| Field | Authenticated value |
|---|---|
| `format` | `proven.extension.approval.v1` |
| `sdkSha256` | Digest of the canonical SDK descriptor in the assignment, including final LF |
| `policySha256`, `reviewSha256` | Exact T13 policy and pre-start authorization file digests |
| `original` | `trial`, `runId`, `receiptSha256`, `projectionSha256` from the first measurement |
| `trials` | Object keyed by the independent 32-character lowercase hexadecimal trial IDs. Each value is the exact reviewed `row` from the corresponding inspection |

Each row has `profile`, `authenticatedSha256`, `snapshot`, `receiptSha256`,
`runId`, `reportSha256`, `strictRecordSha256`, `elfSha256`,
`projectionSha256` and `authoritySha256`. These bind the archive receipt,
issued projection and grant, strict report, consumed checker `final.json`
and published `bin/inventory`. Use the original measurement's `original`
object even if evaluating only a replay. The retained replay receipt does
not supply the original run ID, so the replay inspection leaves it null.
Never accept a null run ID.

## Prepare a protected ticket

```bash
/usr/bin/python3.12 -IBS "$E/queue.py" create \
  --source "$SOURCE" --previous "$PREVIOUS" \
  --review "$REVIEW" --review-sha256 "$REVIEW_PIN" \
  --archive "$FIRST" --archive "$REPLAY" --out "$PRIVATE/ticket.json"
```

Set `$SOURCE` to the clean HEAD and `$PREVIOUS` to the authenticated
previous `ci/proven-extension` tip. Omit `--previous` only at branch
creation. One ticket can cover either or both reviewed profiles. Supply
one `--archive` per row. The command checks every archive member, restores
the exact projected area, replays the approved byte policy and verifies
the worker-side command chain, checker receipts and standalone probes as
data. It uses Git's temporary index and `commit-tree` to add exactly
`policy/extension-runs.json` on top of the selected source. It does not
move any branch or push anything. Record the emitted control commit and
ticket digest. Inspect the single-file overlay before publication.

The authorized owner must independently protect and publish
`ci/proven-extension` with that exact overlay. The workflow accepts one
owner push and first attempt only, with the registry followed by one
hosted Ubuntu 24.04 x86-64 job per listed worker. A digest-only ticket
selects the original Actions artifacts. Participant files and executables
are never put in the overlay. Keep the resulting job archives in the
operator's custody. They include generated sources, fixtures and logs.

## What runs

1. Re-query the study run, worker job and artifact, pin both the GitHub
   ZIP and original session archive, and verify all member checksums.
   Restore the selected snapshot, signed SDK identity, scope, B15
   prerequisites, reviewer chronology, command transcripts, exact
   authority and original strict run inside a network-isolated guest.
   The original raw archives stay separately authenticated.
2. Compare the protected `examples/inventory` tree with the qualified
   base and `operator/t13-pr/` with the original test and claim records.
   Independently verify the frozen `examples/inventory-t13-prior` copy.
   Only the per-operation test lists in its binding policy may change,
   using exactly the reviewed SDK probe assignments. Check these bindings
   in full against the existing operations of the extension.
   Reconstruct the claim and binding inputs, action and checker digests,
   verified command IDs, native tests, HTTP transcripts and mutation
   results. The participant history records each invocation, including
   refusals. Unfiltered diagnostic checks require both developer targets.
   Missing participant `check` or `openapi --check` is reported explicitly
   in `absentParticipantDiagnostics`. It never receives timed credit.
   The replay must run both commands and the entire strict chain.
3. Move the recovered input outside the writable build area. Recheck
   the strict report using the locked Rust inspector. Run the existing
   extension-profile T02 suite and compare both complete generated trees
   to the worker. The external adapter supplies exactly one authenticated
   predecessor to the stock generation API. For the disposable quantity
   propagation fixture alone, apply its same numeric edit to a copy of
   the predecessor. U04 requires its old argument types to agree. No
   synthetic source is used for proof, code execution or publication.
4. Re-audit the archived production, native test and unchanged-control
   action graphs, spawns, verdicts and publications, including the
   historical inputs and missing or substituted predecessor refusals.
   The production HTTP subject is always the worker's published ELF.
   Build Counts and Pressure in independent fresh workspaces. Reuse
   only authenticated upstream material. Each variant requires a
   full-program receipt, native test receipts, exact allowed source diff
   and independent Rust replay of the linked evidence.
5. The separate [observer](observer.sh) uses a private network, PID and
   mount namespace. Only loopback is configured. The project and run,
   SDK lock, controller request, two diagnostic images and frozen judge
   modules are read-only. The process drops privilege before invoking
   [the judge](../judge/README.md). Require all T04–T09 and T13 groups
   including T08 and their socket, state and call-count evidence.
   Run the locked offline T06 validator over the generated, embedded,
   independent and captured HTTP schema bytes. Preserve all exchanges.

## Collect and compare

For each role use its own `$TRIAL`, the supplement's Actions `$RUN`,
the external `$TICKET_PIN` emitted by `create` and a fresh `$OUT`.

```bash
/usr/bin/python3.12 -IBS "$E/collect.py" fetch \
  --ticket "$PRIVATE/ticket.json" --ticket-sha256 "$TICKET_PIN" \
  --run "$RUN" --trial "$TRIAL" --out "$OUT"
```

Verify acquisition from the expected operator branch and commit, registry,
job ID, run attempt and GitHub artifact digest. The collector saves the
ZIP member as `download/extension.tar.zst`, restores the complete hashed
tree under `raw/` and records `authenticated.json`. A failed hosted job
returns nonzero even when its logs were authenticated. Require both the
external archive pin and successful record checks. Never invoke an
executable from a collected archive.

The following paths are relative to `raw/evidence/extension/`.

| Path | Meaning |
|---|---|
| `input.json`, `authority/`, `worker/` | Original review, measurement, projection, source, authority, report, status and evidence links |
| `inspect.json`, `production/` | Strict record and three linked action replays |
| `generation.json`, `T02/`, `prior/` | Independent generation corpus, diagnostics and generated standalone predecessor |
| `counts/`, `pressure/` | Controlled changes, proof, native tests, raw logs, verdict and executable identity |
| `terminal/operator/judge.json`, `terminal/output/judge/` | Sealed request and raw application observations including `oracle/wire.json` |
| `schema.json`, `supplement.json` | Offline validator and supplemental decision with the file ledger |

Use the two newly authenticated **supplement** digests for comparison.

```bash
/usr/bin/python3.12 -IBS "$E/collect.py" compare \
  --first "$FIRST_OUT" --first-sha256 "$FIRST_OUT_PIN" \
  --second "$REPLAY_OUT" --second-sha256 "$REPLAY_OUT_PIN" \
  --out "$PRIVATE/comparison.json"
```

This is an offline comparison of distinct jobs and identities. It requires
the same input closure, projection, complete generation, claims, proof
and test decisions, mutation classifications and check coverage. It
preserves both publication hashes. If they differ, the separate review
of that difference remains required and this command returns nonzero.
Any unexplained change or missing required result blocks release credit.
