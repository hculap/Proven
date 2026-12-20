# Hosted replay of a signed SDK candidate

Use this procedure after the [candidate workflow](RELEASE.md) finishes.
An ordinary replay runs the tagged collector and reviewer on a clean
hosted machine. The separate timing path below keeps the tagged
collector and requires a separately reviewed controller to combine the
two sets of evidence.
The [workflow](../.github/workflows/sdk-qualification.yml) has read access
to actions and contents only. It cannot grant an application capability,
approve a release, sign, publish, or set a protected PR status.

## A transfer interrupted before timing

The [timing controller](../.github/workflows/sdk-timing.yml) permits one
separately attributed observation when the original timing worker reports
curl exit 56 with a connection reset during the first transport half.
It requires the original dedicated timing job, the three completed metadata
downloads and the exact six-file capture without any installation or
measurement. The original failure and transfer time remain evidence.
An installer error, different failure or incomplete measurement after
installation is ineligible.

An operator independently reviews the controller and fixes its exact
source revision. Use the same signed descriptor, descriptor hash and
external authority as for the original candidate. Use absolute paths.
This preparation reads authenticated public release records and writes
only a local ticket commit and the named record.

~~~bash
set -euo pipefail
python3 -IB toolchain/release/supplement.py prepare \
  --source "$SOURCE" --trust "$TRUST" \
  --sdk "$SDK" --sdk-sha256 "$SDK_PIN" --out "$TIMING"
sha256sum "$TIMING"
git diff --name-status "$SOURCE" "$(jq -er .control "$TIMING")"
~~~

Verify that only `policy/timing-supplement.json` was added. Check its
failure identity and archive digest against the original job. After review
the authorized operator submits the new commit to its dedicated branch.

~~~bash
git push origin "$(jq -er .control "$TIMING"):refs/heads/ci/proven-timing"
~~~

The new hosted worker authenticates both records again, downloads the
same signed package anonymously and runs the unchanged measurement tool
and installer from the exact signer checkout. No credentials enter those
steps. Retain the full supplemental job, raw `timing-supplement-1` ZIP,
new run ID and ticket. This job cannot change the original verdict.

The capture may start while unrelated jobs are still in flight. Wait for
both workflows to finish before preparing the inventory. Verify that the
supplemental run has exactly one successful job and a fresh worker. Keep
the timing branch reachable for both replay phases. A fresh qualification
checkout must have the complete signed tag, timing ticket commit, reviewed
controller and prior qualification history available. The ticket SHA-256
and supplementary run number are external operator inputs.

~~~bash
set -euo pipefail
echo "$TIMING_SHA256  $TIMING" | sha256sum --strict -c -
TIMING_CONTROL=$(jq -er .control "$TIMING")
git fetch --no-tags origin refs/heads/ci/proven-timing
test "$(git rev-parse FETCH_HEAD)" = "$TIMING_CONTROL"
~~~

## Before either submission

The release operator authenticates the reviewed controller commit and
controls writes to `ci/proven-qualification`. Use a trusted checkout with the
complete Git history, Python 3.12 and an authenticated GitHub CLI. Check
the actual actor, repository and branch controls separately. A commit
author string and a reviewer name cannot establish that authority.

Use absolute physical paths. Keep all original candidate approvals and
external evidence. Prepare these values from the independent operator
record and the public release.

| Name | Source |
| --- | --- |
| `SOURCE` | Full SHA of the independently reviewed replay controller |
| `RUN`, `ATTEMPT` | Completed GitHub tag workflow and exact attempt |
| `TRUST` | New candidate's original `plan.json`, `review-source.txt`, `expected.json` verification policy and `trusted_root.jsonl` |
| `SDK` | Independently authenticated descriptor and adjacent `.records/` directory, created once by the command below |
| `SDK_PIN` | Externally checked SHA-256 of that descriptor |
| `INSPECTION`, `FINAL` | Two new local paths outside the source checkout |
| `PREVIOUS` | Independently verified current tip of `ci/proven-qualification`, omitted on the first submission only |

All submitted material becomes public, including the source review, task
metadata, later process decisions and their references. Confirm suitability
for publication in advance. Keep private supporting information, agent
traces, authorization headers and credentials outside both tickets.

```bash
set -euo pipefail
umask 077
python3 -IB toolchain/trials/release_import.py create-config \
  --run "$RUN" --attempt "$ATTEMPT" --trust "$TRUST" --out "$SDK"
sha256sum "$SDK"
```

Reuse the same descriptor for measured trials. Confirm the trusted roots,
signer, SHA of the manifest, publication and both build receipts externally.
Do not regenerate the ticket from a new download to explain away a mismatch.

## Submit the inventory

```bash
set -euo pipefail
previous=()
if [[ -n ${PREVIOUS:-} ]]; then
    previous=(--previous "$PREVIOUS")
fi
extra=()
if [[ -n ${TIMING_CONTROL:-} || -n ${TIMING_RUN:-} ]]; then
    extra=(--timing-control "${TIMING_CONTROL:?}" --timing-run "${TIMING_RUN:?}")
fi
python3 -IB toolchain/release/qualification.py prepare \
  --source "$SOURCE" --trust "$TRUST" --sdk "$SDK" --sdk-sha256 "$SDK_PIN" \
  --out "$INSPECTION" "${previous[@]}" "${extra[@]}"
sha256sum "$INSPECTION"
git diff --name-status "$SOURCE" "$(jq -er .control "$INSPECTION")"
```

The [ticket tool](../toolchain/release/qualification.py) writes a local
Git object and the exact ticket record. It leaves branches and the index
untouched. Confirm that the only change against the controller is the
addition of `policy/qualification.json`. Inspect the actual full contents,
including all reported failures. The authorized operator submits the new
commit with an ordinary fast-forward push.

```bash
git push origin "$(jq -er .control "$INSPECTION"):refs/heads/ci/proven-qualification"
```

The [runner](../toolchain/release/hosted.py) checks the source, tag,
authenticated metadata, IDs, SHA-256 and length before using each ZIP.
Only the GitHub record retrieval step receives a read token. A separate
step checks the reviewed installer and downloader against the original
tag, refreshes the pinned public trust material, and downloads both
public copies anonymously. The runner disconnects networking, drops
privileges and opens the original tag in a clean detached worktree.
Two independent offline signature checks bind the current package and
an update also verifies the previous signature. All review scripts run
without access to the API token.

## Review and submit the decision

Independently authenticate the first controller run, the exact ticket
record hash `INSPECTION_PIN` and all retained files. Verify the raw jobs,
signatures, identities, immutable originals, source inputs, release
records and timestamps as specified by [the review procedure](RELEASE.md#replay-on-the-trusted-operator-checkout).
The first pass produces `replay/inventory.json` and confers no approval.
The authenticated inventories and API records are frozen for both passes.

Create `REVIEWS` outside the checkout only after that review. Put the exact
`review.txt`, `review.json`, and separately authored technical decisions
in this directory. Use the same schema and relative names as the manual
procedure. Each decision file lists every pending event with a specific
role, explanation and SHA-256 of its supporting evidence, following
[the observer rules](../tests/sdk/observer/README.md#purpose-review).
Use UTF-8 evidence files next to that decision with simple lowercase
names ending in `.txt`, `.md` or `.json`. Bind the exact index, observation
and root records where applicable. A location match alone cannot
discharge a pending event. Omit jobs with no unresolved events.

| Job | Decision path relative to `REVIEWS` |
| --- | --- |
| installed | `first/reviews/installed.json` |
| standalone | `first/reviews/standalone.json` |
| second | `second/reviews/second.json` |
| replay | `second/reviews/replay.json` |

For the permitted application ELF difference only, provide the reviewed
`applicationDifference.json` and its bound `application-evidence.txt`.
Other differences remain failures. Include only required files. Pass the
externally authenticated digest of `review.json` as `REVIEW_PIN`. Use
the current reviewed replay branch tip as `PREVIOUS`.

```bash
set -euo pipefail
python3 -IB toolchain/release/qualification.py decide \
  --inspection "$INSPECTION" --inspection-sha256 "$INSPECTION_PIN" \
  --reviews "$REVIEWS" --review-sha256 "$REVIEW_PIN" \
  --previous "$PREVIOUS" --out "$FINAL"
sha256sum "$FINAL"
git diff --name-status "$SOURCE" "$(jq -er .control "$FINAL")"
```

After authenticating the complete new record, the authorized operator
submits the second controller commit.

```bash
git push origin "$(jq -er .control "$FINAL"):refs/heads/ci/proven-qualification"
```

The new clean machine repeats the download and collection and checks
the index digest before accepting a review. No stage edits an
observation, overwrites a job status or treats a failed launch as a pass.

### Reading a supplemental inventory

The inventory ticket pins both complete API snapshots. The runner checks
the separate timing ticket, exact SDK, original failure, workflow bytes,
job, artifact ID, SHA-256, size and schedule again before and after the
transfer. The offline checks bind the operator's signed-source checkout,
original ZIP and extra ZIP, nested archives and complete file inventories.
The [controller](../toolchain/release/recovery.py) rechecks the timing
command and source closure against the signed tree. It requires the same
CLI, archive, signature, lock, manifest, SBOM, build receipt and fixture,
and a separate authentic controller, run, boot and session.

* `observations.timing` remains failed in `replay/inventory.json`.
  `first/timing/evidence` retains the incomplete transfer.
* `observations.supplementalTiming` identifies the new successful job.
  `first/supplement/evidence` holds its original measurement.
  `timingSupplement` records the separate controller and authenticated
  job, archive, inventory and result references.
* `first/timings.json` includes the interruption and both clock sources.
  It preserves the original application measurements and rechecks the
  diagnostic replay, proof events, cache refusals, CLI/MCP parity, repair,
  launch and timing checks using the unchanged measurement functions.

The signed release, original attempt and interrupted transfer remain
separate from this decision. Inspect all three before supplying the
normal inventory review. The second pass cannot select a new timing run.

## Read the result

Check every action log and authenticate each artifact digest against
its exact run, attempt and controller commit. Save all artifacts, including
any failed attempt. `replay-1` contains `export.json` hashes, the frozen
record and fresh checks, reports and partial diagnostics.
`originals-1` preserves the input ZIPs by authenticated artifact ID.
The two fresh asset sets are separate `download-first-1` and
`download-second-1` artifacts retained for three days. Keep them promptly.
Use `input/` plus the original ZIPs for the manual replay if needed.
Operator paths, transfer timings and control run IDs can vary across
machines. The checked release, application inputs and original raw
evidence stay identical.

The second pass reports `replay/qualification.json` on a completed
reconciliation. The first release intentionally preserves the reviewer's
`NO_UPDATE_YET` exit 3 and the job failure. SI04 remains open. A verified
two-version update and every other candidate check are required for
`CANDIDATE_CROSS_CHECKED`. Neither result decides final demo acceptance.

```bash
PROVEN_SIGNED_SDK="$SDK" PROVEN_SIGNED_SDK_SHA256="$SDK_PIN" \
  python3 -IB toolchain/release/test_qualification.py -v
python3 -IB toolchain/release/test_supplement.py -v
python3 -IB toolchain/release/test_recovery.py -v
```
