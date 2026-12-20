# Rehearsing an installed SDK

These are operator tools for SDK01–SDK06, AG03, SI04 and SI05.
Run them outside the application. A person using the SDK needs only the
[release prerequisites](../../release/README.md) and a supported machine.
The Rust CLI, generated service and verifier run from the authenticated SDK.
The controller uses Python to prepare the guest and collect observations.
The guest exposes that interpreter only at a separate operator path.

## Authority and isolation

* Use a disposable GitHub-hosted Ubuntu x86-64-v3 worker for each of the
  acquisition, installed, timing, standalone and update jobs. The source
  workflow is [distribution.yml](../../.github/workflows/distribution.yml).
  Its unsigned packages are rehearsals. Signed runs must use the matching
  release workflow and the external trust policy in the release guide.
* Before use, authenticate the source revision, worker, workflow, artifact
  origin, transfer and all supplied pins outside the rehearsal. Use the
  recorded hash of the reviewed control file from that revision and the
  externally bound build receipt. An untrusted upload cannot supply its own
  trusted digest, authority, launch review, time records or approval.
* Start with no SDK prefix, compiler setup, user cache, project, model key
  or writable source checkout in the subject. Keep download assets separate
  from policy files, credentials, controller sources and writable outputs.
  Use absolute physical paths throughout and fresh output and scratch
  directories under existing parents. The controller rejects overlapping
  scratch and evidence directories.
* `offline.sh` installs in an isolated network namespace as an unprivileged
  user. The passive [SDK observer](../../tests/sdk/observer/README.md)
  and `guest.sh` each start a new PID, mount and network namespace, with
  loopback as the sole interface, a small Linux userland and a read-only
  SDK bind mount. The subject PATH offers no Python or Rust toolchain.
  The observer owns the incoming test commands and the kernel trace.
  The timing guest is separate and cannot attest launch-purpose decisions.
* Keep all command transcripts and failed jobs. The operators must
  independently review the Rust source and dependencies, launch purposes,
  release trust root and the checkout separation. A successful process
  exit or a timing capture by itself grants no release approval.

## Record the installed exercise

`ASSETS` holds the three built assets and, for signed installation, the
signature bundle. `RECEIPT` points to the authenticated distribution
`result.json`. `RECEIPT_PIN` and `FIXTURE_PIN` are independently supplied
lowercase SHA-256 values. `SESSION` is a fresh operator ID. Pass
`--policy "$POLICY" --roots "$ROOTS"` for a signed release. Omitting both
is allowed only for a `proven.preflight.v1` archive. In that case the
controller checks the build receipt, archive layout and sealed file set
without activating an installation or claiming a signature check.

```bash
python3 -IB toolchain/install-checks/run.py exercise \
  --assets "$ASSETS" --receipt "$RECEIPT" --receipt-sha256 "$RECEIPT_PIN" \
  --fixture "$PWD/toolchain/cli/hello-control.json" --fixture-sha256 "$FIXTURE_PIN" \
  --policy "$POLICY" --roots "$ROOTS" \
  --work "$JOB/work" --out "$JOB/evidence" --session "$SESSION"
```

The archive inventory, every member and both installed identities are
measured before and after the exercise. The [quickstart](../../tests/sdk/README.md)
runs project creation, real TCP requests, repeated builds, strict proof,
tests, mutation, reporting, OpenAPI and command-line controls. It changes
the reviewed greeting in a disposable copy, checks stale publications and
rejects the single approved proof hole. The original shipped starter is
unchanged. `actions.json` joins the six positive full-program builds and
the rejected proof to hashes, raw action records, actual cache and process
statuses, verdict files, publications and checker transcripts.

`result.json` reports `OBSERVED` for a completed observation or
`NEEDS_PURPOSE_REVIEW` with exit 6 for unclassified executables. In the
latter case `export.json` is still available for the independent standalone
test. A failed capture remains failed. Review cannot change an incomplete
exercise into a completed one.

Transfer only `exercise/result/capture/application` to the standalone
subject. Bind `APP_PIN` to the first operator's authenticated export record.
Use a different machine, job and session. The standalone guest has no SDK.

```bash
python3 -IB toolchain/install-checks/run.py standalone \
  --application "$APP" --sha256 "$APP_PIN" --source-session "$SESSION" \
  --session "$SECOND_SESSION" --work "$SECOND/work" --out "$SECOND/evidence"
```

Save the evidence trees outside the subject. Archive raw bytes with
checksums and preserve paths, symlink restrictions and file modes,
including directory modes under `exercise/result/capture/starter`.
Exclude scratch user caches and temporary directories. The observer,
captured starter, operator logs, checksums and in-project `out/` files
must survive the transfer.

## Inspect application and helper launches

Stage the first evidence tree as `$ROOT/installed/evidence` and the
second as `$ROOT/standalone/evidence`, with `$ROOT/assets` holding the
authenticated release assets. Verify both transfers before replay.
Use a clean operator checkout at the capture revision with the source
objects available locally. The purpose index accepts the exact Bazel ELF
from that SDK or a separately supplied byte-identical copy. It opens the
self-extracting archive as data, and never executes the file.

```bash
python3 -IB toolchain/install-checks/purpose.py \
  --exercise "$ROOT/installed/evidence" --receipt-sha256 "$RECEIPT_PIN" \
  --observation-sha256 "$OBSERVATION_PIN" --bazel "$BAZEL" \
  --out "$ROOT/purpose"
```

`OBSERVATION_PIN` covers `exercise/observation.json`. `purpose-index.json`
binds the raw kernel records, original output, executable catalog, launch
ancestry including re-exec and PID reuse, direct Bazel root, private
worker paths, independently captured command envelopes, timed launches,
self-extractor key, embedded tool bytes, compiler inputs and available test
image evidence. The source links are repository-relative paths at the
recorded commit with their blob bytes hashed by SHA-256. A path match
cannot measure the transient executable bytes. The kernel trace does not
provide child arguments. Use the recorded Rust call sites, launch logs
and protected tool implementation to check the purpose separately.

Every index is marked `UNREVIEWED`. Exit 0 means the index was built
without unmatched paths and scope gaps. Exit 6 leaves capture or evidence
gaps, including failed exercise runs. Neither result supplies approval.
For every pending event use the [independent purpose-review procedure](../../tests/sdk/observer/README.md#purpose-review).
Keep the review and linked source evidence outside both captured trees,
with each review file and its authority authenticated separately.
An observed delegation or incomplete decision prevents acceptance.

```bash
python3 -IB toolchain/install-checks/audit.py \
  --root "$ROOT" --assets "$ROOT/assets" \
  --exercise installed/evidence --standalone standalone/evidence \
  --receipt-sha256 "$RECEIPT_PIN" --fixture-sha256 "$FIXTURE_PIN" \
  --exercise-review reviews/installed.json --exercise-review-sha256 "$REVIEW_PIN"
```

Supply the corresponding `--standalone-review` and
`--standalone-review-sha256` when that trace needs review. A review
pair can be omitted for an observation with no pending events. The audit
verifies the controller source hashes, rechecks assets and proofs, writes
`ledger.json` and invokes the frozen `tests/sdk/audit.py` to decode the
original raw records. It saves the complete transcript and
`audit-result.json` only after successful cross-checks. Exit 6 requires
investigation. Keep incomplete replay records and use a fresh destination
for a subsequent audit.

## Compare two independent packages

Use separate clean builds of the same version and revision. Authenticate
each run, checkout and asset transfer independently. Run the audit above
for each package, then use its authenticated `audit-result.json` digest.
Keep the assets inside that build's own evidence root.

```bash
python3 -IB toolchain/install-checks/reproduce.py index \
  --root "$ROOT" --assets assets --audit-sha256 "$AUDIT_PIN"
python3 -IB toolchain/install-checks/reproduce.py compare \
  --first "$FIRST/comparison.json" --first-sha256 "$FIRST_INDEX_PIN" \
  --second "$SECOND/comparison.json" --second-sha256 "$SECOND_INDEX_PIN" \
  --out "$NEW_OUTPUT"
```

The index captures exact IR and OpenAPI bytes and the complete stable
operation and property rows, including assumptions, authority dependencies,
formula hashes, checked bodies, arithmetic model, proof and test statuses.
It removes evidence paths and per-build action IDs from the compared claim
view after binding them to the audited actions. It checks every required
test and mutation, the standalone strict decision, proof status, exclusions
and identity of the executed ELF. HTTP remains tested only. Invocation
IDs, per-run logs, wall times and executable digests remain separate.

The signed path invokes `release/compare.py`. Each signed capture must include
`lane.json` from its independent builder and `host.json` from the capturing
worker. The [candidate workflow](../../release/RELEASE.md) produces these records.
The comparison index distinguishes the scheduler identity `buildRunId` from
the exact observation session `runId`. Across both builds and installations
it checks separate job records, physical boot digests and raw observation IDs.
In unsigned preflight only,
the per-run package stem and corresponding asset filenames differ by
construction. Those names are validated against the original build
record before comparing descriptions without that attribution. Archive
and SBOM bytes must still agree. Exit 3 requires review of differences,
exit 6 records a missing input or failed check. Supply a documented ELF
difference via `--explanation ABS --explanation-sha256 PIN` as described in
the [release guide](../../release/README.md). SDK comparison is separate
from PRD T14, which also reproduces the application extension.

## Time the developer workflow

For both installed and timing jobs capture `date --utc -Ins` immediately
before and after the artifact transfer as `download-start` and
`download-end`. Place these records under each job's evidence directory
after collection. Preserve original failures and scheduler job records.
Run the following on a fresh independent job against the same archive.
Use the same signed or preflight mode as the first exercise.

```bash
python3 -IB toolchain/install-checks/measure.py \
  --assets "$ASSETS" --receipt "$RECEIPT" --receipt-sha256 "$RECEIPT_PIN" \
  --fixture "$PWD/toolchain/cli/hello-control.json" --fixture-sha256 "$FIXTURE_PIN" \
  --policy "$POLICY" --roots "$ROOTS" \
  --work "$THIRD/work" --out "$THIRD/evidence" --session "$THIRD_SESSION"
```

The controller checks read-only discovery, command help, CLI and MCP
descriptions and contracts. It exercises denied execution on the default
server. A separately issued operator grant covers only the reviewed
greeting and exact single-function proof change, with MCP execution
limited to `check`. The two clients must produce the same open obligation
and deterministic artifacts on distinct runs. The harness checks goal
retrieval, forbidden escalation, failed strict reporting, repair with a
filtered and then full development check, fresh full-program proof,
test, mutation and strict reporting. It changes a protected source, then
the exact verdict cache flag in the private evidence, verifies both
refusals, restores the bytes and checks the live HTTP response. Timing a
repeat never credits a cached result as a fresh verdict.

To also measure a separately reviewed project, use
`--operator ABS_OPERATOR_JSON --operator-sha256 PIN`. This optional control
accepts an external operator profile with exactly these fields.

| Field | Authenticated input |
| --- | --- |
| `format` | `proven.measurement.v1` |
| `revision` | Exact SDK source revision |
| `project`, `operations` | Reviewed project name and operation IDs including technical routes |
| `reviewer`, `approval` | External review identities checked by the controller owner |
| `rules` | Relative path to the additional review record |
| `files` | Exact relative-path to SHA-256 map for all direct files in sibling `bundle/` |

The operator supplies the complete additional approved policy, reference,
claims, checks and baseline under `bundle/`. It cannot replace installed
paths. Only the installed checker is executable in this combined authority
tree. The additional project must use the standalone general profile
without external test operators. Its CLI strict proof is checked separately
from the default sample. It cannot grant itself access via MCP.

Stage the timing output under `$ROOT/timing/evidence`. Use a digest-bound
copy of the GitHub attempt's complete jobs response with its `jobs` array.
The scheduled names must coincide with the recorded job names. Supply
the digest of `timing/evidence/result.json` and of `audit-result.json`.

```bash
python3 -IB toolchain/install-checks/times.py \
  --root "$ROOT" --timing timing/evidence --jobs "$JOBS" \
  --jobs-sha256 "$JOBS_PIN" --audit-sha256 "$AUDIT_PIN" \
  --timing-sha256 "$TIMING_RESULT_PIN"
```

`timings.json` distinguishes transfer, installation, creation through first
response, cold proof and publication inside `dev`, explicit and repeat
builds, edit through diagnostic, request and process latency, repair and
recheck, and subsequent full verification. Queue figures report job
creation to start and may include prerequisite waits. The UTC transfer
bracket includes artifact-action overhead. Guest intervals use monotonic
time. Sampled process-group RSS can miss peaks or double count shared
pages. GNU time and wait4 report process maxima. Use raw transcripts for
all failure codes and command boundaries. The shipped upstream library is
measured separately from the initially empty user cache and from bootstrap.

## Check signed updates

Obtain two different signed releases in sequence and independently pin
both policies, downloads, the current trust roots and a distinct unrelated
root set. Keep all private signing material outside the worker.

```bash
python3 -IB toolchain/install-checks/run.py update \
  --old-policy "$OLD_POLICY" --old-downloads "$OLD_DOWNLOADS" \
  --policy "$POLICY" --downloads "$DOWNLOADS" \
  --roots "$ROOTS" --other-roots "$UNRELATED_ROOTS" \
  --work "$UPDATE/work" --out "$UPDATE/evidence" --session "$UPDATE_SESSION"
```

This runs `release/rehearse.py` in the offline installation namespace.
It retains failures for damaged manifests and assets, wrong trust, invalid
signatures and rollback. The approved old version remains active during
negative controls. An observed update requires review of the signature
evidence and separate installed runs. Two unsigned builds or two runs of
the same release cannot supply this test.

## Data-only controls

```bash
python3 -IB toolchain/install-checks/test_checks.py
python3 -IB toolchain/install-checks/test_measures.py -v
python3 -IB toolchain/install-checks/test_audit.py -v
python3 -IB toolchain/install-checks/test_purpose.py -v
python3 -IB tests/sdk/test_sdk.py -v
python3 -IB tests/sdk/observer/test_observer.py -v
python3 -IB release/test_release.py -v
```

For the optional archived inventory control use its historical locks
as described in the [release guide](../../release/README.md#local-controls).
Fixture tests verify the collectors and their refusal paths. Product
acceptance requires the real SDK, native prover, launch records, signed
package, independent observations and applicable reviews.
