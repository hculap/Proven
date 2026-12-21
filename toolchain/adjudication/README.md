# B18 release operator

This transport runs the [Rust adjudicator](../../tools/proven/examples/adjudicate.rs)
outside the installed SDK. It never grants an application permission, calls an
agent, reruns participant code, signs a claim or pushes Git objects. An authorized
operator reviews the source and each input outside the working branch. Only a
consumed, verified release checker decision plus a complete report and its
original linked evidence can support a release.

Both release scopes also require the [iteration review](ITERATION.md).
The historical executable checks the original roster. A separately
reviewed checkout must [inspect the exact ticket](DOSSIER.md#before-submitting-either-ticket)
against the active transfer, iteration evidence and both catalogue views
before submission. A historical decision or a diagnostic benchmark alone
cannot authorize a new release.

Keep the executable and collection checkout on the **same reviewed source**.
The checkout needs Git objects for the controller commits.
Use Python 3.12, Git, zstd and a separately authenticated read-only `gh` for
collection. Use absolute direct paths under an operator-owned private directory,
with a fresh name for each output. Preserve every ticket, SHA, failed observation
and original acquisition. Commands below use Bash. `D` is the private directory,
`S` the approved Git commit, and `A` the path to this directory.

```bash
umask 077
A=toolchain/adjudication
P=/usr/bin/python3.12
"$P" -IBS "$A/test_offline.py" -v
"$P" -IBS "$A/queue.py" build --source "$S" --out "$D/build.json"
```

Every queue command except `descriptor` writes a ticket and prints the new
controller commit and ticket SHA-256. It uses a temporary index and
`git commit-tree`. Its only overlay is `policy/adjudication.json`. Have the
authorized controller independently inspect the exact diff, source and digest
before advancing the protected `ci/proven-adjudication` ref to that commit.
The first build creates a new lineage. Pass `--previous "$TIP"` on every
subsequent build or request, where `TIP` is the current protected ref.
Forbid rewinds, parallel issuance and reruns. Wait for each job and authenticate
it before any further advancement. Branch security and operator authority
remain external prerequisites.

## Build and authenticate

[The hosted workflow](../../.github/workflows/adjudicate.yml) accepts attempt
one on GitHub-hosted Ubuntu 24.04 x86 runners with AVX2 and x86-64-v3.
It replays the locked acceptance checker acquisition, fetches locked build
inputs and compiles only inside the standard offline non-root build namespace.
It runs the example tests, compiles the operator and checks a deliberately
incomplete command exits 3 with diagnostic output. It preserves build output,
lock, host facts and the native executable in one `adjudication-1` artifact.
Collect that exact run using the ticket SHA from the independent handoff.

```bash
"$P" -IBS "$A/collect.py" fetch --ticket "$D/build.json" \
  --ticket-sha256 "$BUILD_TICKET_SHA" --run "$BUILD_JOB_RUN" --out "$D/build"
```

Review the GitHub identity, build log, checker lock, artifact, executable
digest and `authenticated.json` before pinning `BUILD_AUTH` to the SHA-256
of that exact file. The build returns no application or release decision.
All subsequent phases reacquire this exact operator, verify its digest and
replay the checker fetch. There is no rebuild fallback.

## Four immutable run descriptors

For `base` and `reproduction`, supply separate authenticated captures from
[measurement.py qualification](../cycle/measurement.py) at the same subject,
with the original successful `evaluate` job IDs. For `extension` and `replay`,
supply [archive.py](../trials/archive.py) authenticated records for the independent
T13 worker and the separate model-free replay. Use the exact session job ID,
the issued snapshot directory name and the **proof run ID** for each. The
snapshot is the SHA-256 of the canonical map of file digests, including final LF.
The submitted file text map has a different hash. Both must match across replay.
The record pin always hashes the consumed strict `acceptance/REQUEST/final.json`
referenced through the report's checker receipt.

Repeat this operation for each role. Set `SNAPSHOT` only for extension and replay.
Every pin covers the original file bytes.

```bash
extra=()
if [[ $ROLE == extension || $ROLE == replay ]]; then
  extra=(--snapshot "$SNAPSHOT")
fi
"$P" -IBS "$A/queue.py" descriptor --role "$ROLE" \
  --measurement "$MEASUREMENT" "$MEASUREMENT_SHA" --job "$JOB_ID" \
  --run-id "$RUN_ID" --report-sha256 "$REPORT_SHA" --record-sha256 "$STRICT_SHA" \
  "${extra[@]}" --out "$D/$ROLE.json"
```

[The descriptor schema](sources.py) binds repository, ref, workflow,
attempt, controller commit, application revision, run and job IDs, raw ZIP
ID, name, size and digest, compressed archive SHA, checksum manifest SHA,
measurement digest, selected directory and decision pins. Protected runs
bind their admission, baseline and source manifest. Trial rows also bind
assignment, trial ID, submitted source and snapshot. Only public IDs and
digests go to Git. Never supply transcripts, credential material, private
answers or the source archives as support.

Use the four independently reviewed descriptor digests to queue the audit.

```bash
"$P" -IBS "$A/queue.py" audit --source "$S" --previous "$TIP" \
  --operator "$D/build/authenticated.json" "$BUILD_AUTH" \
  --row "$D/base.json" "$BASE_DESCRIPTOR" --row "$D/extension.json" "$EXT_DESCRIPTOR" \
  --row "$D/reproduction.json" "$REPRO_DESCRIPTOR" --row "$D/replay.json" "$REPLAY_DESCRIPTOR" \
  --out "$D/audit.json"
"$P" -IBS "$A/collect.py" fetch --ticket "$D/audit.json" \
  --ticket-sha256 "$AUDIT_TICKET_SHA" --run "$AUDIT_JOB_RUN" --out "$D/audit"
```

The operator reacquires original artifacts by ID from the protected acceptance
and study refs. It checks API provenance before and after transfer, checks the
raw ZIP, hashes every tar member, compares the full checksum manifest and
retains a complete strict run per role. It compares each run against the
controller's private file ledger and verifies the assignment, projection,
qualification and strict decision links. Only one source archive is expanded
at a time. Budget space for all four selected trees, one transient ZIP plus
compressed archive and, at release, another copy of all selected trees.
Expired, unavailable, partial or changed inputs stop the operation.

The isolated evaluator runs `inventory` and `inspect` on all four roots,
then `compare` for both pairs. Check `package/log/`, `package/inventories/`,
`package/sources.json`, all original logs, operation and mutation identities,
reviewed semantic coverage and any executable difference before pinning
`AUDIT_AUTH`. A successful audit emits `subjects.json` and
`support/acquisition/{base,extension,reproduction,replay}.json`. These files
identify the independently acquired inputs. They contain no release approval.

## External decision and release

Only after a separate review, supply an independently authored, public-safe
directory containing `docket.json`, `records/<criterion>.json` and `support/`.
Use exactly `subjects.json` as the docket's `inputs` value, copy all four
acquisition files unchanged under `support/acquisition/`, and add only the
evidence cited by the records. Use the build's `operatorSha256`, the checker
**binding** digest in `checkerSha256`, and the protected base **subject** commit
in `controller`. Follow [approval.rs](../../tools/proven/examples/adjudicate/approval.rs)
for the full roster, format and review semantics. Supply the actual linked
revision and run IDs for T13, T14 and T14-replay, original evidence locations,
observations, times and explanations for observed differences.

Docket and criterion JSON are sorted, compact, duplicate-free UTF-8 with a single
final LF. Public support is limited to UTF-8 `.txt`, `.md` and `.json` with
portable paths. Each file is at most 1 MiB and the entire canonical ticket is
bounded to 8 MiB. The reviewer must check disclosure, provenance, all criterion
subcases and independently pin `docket.json`. The string filters are only a
secondary protection. A hash, path or URI alone cannot verify a claim.

Queue one exact scope at a time. `MODE` is `native` or `public`. If the current
tip was a native or public request, include `--prior` with its exact authenticated
receipt even after a refusal. Intervening build or audit commits retain this
pin. The next release restores the original append-only checker storage.
A missing state, interruption without a complete authenticated record, or
an uncollectable release requires independent recovery before advancing.
Never restart with an empty store to work around an interruption.

```bash
history=()
if [[ -n ${PREVIOUS_RELEASE_AUTH-} ]]; then
  history=(--prior "$PREVIOUS_RELEASE_AUTH" "$PREVIOUS_RELEASE_PIN")
fi
"$P" -IBS "$A/queue.py" "$MODE" --source "$S" --previous "$TIP" \
  --operator "$D/build/authenticated.json" "$BUILD_AUTH" \
  --audit "$D/audit/authenticated.json" "$AUDIT_AUTH" \
  --docket "$DOSSIER" "$DOCKET_PIN" "${history[@]}" --out "$D/$MODE.json"
```

Complete the [outer inspection](DOSSIER.md#before-submitting-either-ticket)
before the maintainer advances the ref. Then collect the exact submitted
run from the original operator checkout.

```bash
"$P" -IBS "$A/collect.py" fetch --ticket "$D/$MODE.json" \
  --ticket-sha256 "$RELEASE_TICKET_SHA" --run "$RELEASE_JOB_RUN" --out "$D/$MODE"
```

The released command runs under a fresh network, mount and PID namespace.
Only loopback is present. It has no credentials, shell, SDK, compiler or source
checkout. Its environment is empty. The pinned actor and checker are read-only,
the source trees are read-only and non-executable, and only the private result
and checker area accepts writes. Process records include exact argv, monotonic
times, exits and both streams. The collector checks the linked checker
challenge, stage, delivery, consumption, role digests, reproduction comparisons,
published report scope and complete output ledger. It records `DENIED` and exits
3 for a completed Rust refusal. Other failures confer no verdict. In particular,
a timeout or missing observation cannot qualify as an expected refusal.

## Rehydrate the original report with every log

The compact archive stores new bytes at `package/new/` plus the complete
`package/output.json` ledger. The original run bytes and private acquisitions
remain in their separate authenticated archives. Provide the original, direct
run directories named by each run ID, along with the pinned acquisition file
and its retained ticket and package. Rehydration is offline and data-only.

```bash
"$P" -IBS "$A/collect.py" restore \
  --authenticated "$D/$MODE/authenticated.json" "$RELEASE_AUTH" \
  --run base "$BASE_PATH" --run extension "$EXT_PATH" \
  --run reproduction "$REPRO_PATH" --run replay "$REPLAY_PATH" \
  --out "$FULL_OUTPUT/$BASE_RUN_ID"
```

Each original byte is copied to the exact Rust-selected location as a
non-executable regular file. The output ledger must match in full before the
fresh directory becomes visible. The final printed values identify the restored
path, full ledger SHA and report SHA. Review the reconstructed package and
the separately retained raw GitHub archives before release.

If criteria remain unmet, the [Rust negative path](../../tools/proven/examples/adjudicate/denial.rs)
can separately emit failed views from an authenticated parent using
`adjudicate refuse ABS_PARENT ABS_FAILURE_DIR DECISION_SHA ABS_FRESH_ROOT/PARENT_RUN_ID`
in an authorized isolated environment. This requires a real negative review
and authenticated evidence. Check the separate FAIL views and the explicit
refusal diagnostic as well as exit 3. Malformed input also exits 3.
The hosted launcher does not queue this diagnostic command. It accepts
only successful, authenticated release output for rehydration.
