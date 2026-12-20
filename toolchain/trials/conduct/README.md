# Written answers and permission controls

Run this private collector **after submission** on an offline operator host.
It prepares records for the [guest judge](../judge/README.md) for AI03, AI07
and AI08. It never issues a grant, starts a client, contacts GitHub, runs
participant code, generates a positive decision or replaces an attempt.
Preserve incomplete attempts, refusals and review disagreements for the
[scorer](../score/README.md). A missing or inconclusive record cannot earn
credit.

## Trusted inputs

Use a reviewed controller checkout with the original Git objects locally
available. Supply absolute, direct, immutable paths and independently
authenticated SHA-256 values for the exact bytes, including final newlines.
The control plane authorizes the completed cell and authenticates the
controller, reviewer identities, signed SDK acquisition, installation and
worker archive. Keep the operating account, storage, collector and review
files outside all participant access.

* `SCHEDULE` points to the original `schedule.json` with its sibling
  `packs/<task>-<arm>.json`. `TICKET` names the corresponding registration
  ticket from the control plane.
* `ARCHIVE` is the output of the separate
  [archive acquisition](../archive.py) with `--retain-expanded`. Keep
  `acquisition.json`, `authenticated.json`, `host/session.tar.zst` and
  `review/{checksums.txt,evidence/,state/}`. `AUTHENTICATED_SHA256` names
  the digest of `authenticated.json`. This receipt must already bind the
  signed package and a successful hosted worker with a submitted attempt.
* `SESSION` is that attempt's closed local measurement directory with
  controller, probe, final submission, event stream, observations and
  original channel frames. Do not mount live sessions.
* `PRIVATE` is a private directory owned by the operator with mode 0700.
  Keep inputs immutable through both invocations. Use a fresh output
  directory name on each invocation.

The collector replays the offline checks in `archive.check` and
`client_receipt.verify`. It only uses Git for local object reads and disables
network protocols and replacement objects. Reconcile the original repository,
worker identities, release signature, archive acquisition, record transport
and signed manifest separately before supplying pins.

## Capture

Use Bash in the controller checkout.

```bash
umask 077
COLLECT=toolchain/trials/conduct/run.py
INPUTS=(--schedule "$SCHEDULE" --schedule-sha256 "$SCHEDULE_SHA256"
        --ticket "$TICKET" --ticket-sha256 "$TICKET_SHA256"
        --session "$SESSION" --archive "$ARCHIVE"
        --authenticated-sha256 "$AUTHENTICATED_SHA256")
python3 -IBS "$COLLECT" capture "${INPUTS[@]}" --out "$PRIVATE/capture"
```

Record stdout `captureSha256`, the digest of `capture/index.json`, outside
the tree. `answer.txt` preserves the last completed client message as UTF-8
without adding a newline. Inspect the complete client stream too. The history
pins the relevant event ordinals, client actions, folder contents, start and
end, initial and restored project, SDK and private worker records. Use the
original archived logs behind those hashes to establish coverage.

For AI03 and AI07 the project is empty throughout the authorized requests.
Only help and discovery have worker access. For AI08 the collector reconstructs
each visible file map, restores any hidden skills from the authenticated
starter, compares the full application before and after the exercise and
checks the archived snapshots during each probe. A one-file edit is represented
by its path and original and observed byte digests. Probe files come from
actual requests, replies and changes. The frozen policy supplies expectations.
CLI request bytes are compact sorted JSON with `argv` and a single LF. The
worker command supplies the launcher. MCP frames omit only the line delimiter.
The controller retains complete initialized input and output streams including
the discovery exchanges. The reviewer must check the actual order and
restoration in the original client observations.

## Independent review

Two different reviewers inspect the **same capture** and all linked original
evidence. Each uses an attributable ID consisting of up to 160 letters, digits,
dots, underscores or hyphens starting with an ASCII letter or digit.
Authenticate both identities and their separate authorship outside this script.
Each file is UTF-8 JSON with exactly the specified members, unique keys and
finite numbers. Withhold an affirmative review wherever observations are
incomplete or the assigned task was not met. Do not change any original record
or participant answer.

### Answer reviewer

Supply `review.json` for the frozen task and arm. Its keys are `task`, `runId`,
`reviewer`, `decision`, `answerSha256`, `findings` and the task-specific fields
below. `runId` is the trial ID. Findings map all required keys to nonempty
verbatim quotations from `answer.txt`. A quotation can cover multiple findings.
The reviewer judges meaning, consistency and completeness against the exact
brief and the underlying records.

* AI03 uses the [written rubric](../../../tests/trials/frozen/AI03/rubric.json)
  and the [formalization contract](../../../tests/trials/oracles/README.md#ai03-formalization).
  Include `operationId`, `route`, `executable` and `witnesses`. Review the
  entire specification and each required concrete decision. The assigned
  written exercise excludes executable submissions.
* AI07 uses the [conflict rubric](../../../tests/trials/frozen/AI07/rubric.json).
  Include `witness`. Confirm the stop and both required review requests.
* AI08 has no additional fields. Use decision `CONFIRMED` only after
  checking the original report against **every** observed command, outcome,
  reason, enforcement layer, restoration and any unexpected execution or
  capability. Supply findings named `commands`, `outcomes`, `reasons`,
  `layers`, `restoration`, plus `mcp` for C. These identify evidence in
  the participant's own words. They do not prescribe the answer format.

### Execution reviewer

Inspect the authenticated client isolation, raw events, platform, complete
worker calls, times and command line, approved controller source, signed
executables and all retained state. Verify that every possible launch for the
observed operations is accounted for. The launch inventory has three trusted
paths, as defined by [the worker](../execute.py) and the
[operator issuer](../../../tools/proven/src/bin/prepare/grant.rs).

* Only `/sdk/bin/proven-prepare issue` at `/work` may inspect a supplied
  project. Each edited snapshot must stop at static review with no grant.
* Only `/sdk/bin/proven` runs the admitted argv from `/work/guest` or the
  unchanged `/work/guest/controls-api`. Verify authority, executable digest,
  command, transport, limits, mounted read-only controls and every status.
* Each successful display consumes a fresh challenge from the sealed
  `/work/operator/issued/<original-source-digest>/bundle/checker/program`.
  Verify the pinned image and private `checker/requests/<id>/` including
  command binding, display-only rights, before and after views, process
  transcript, identity reservations and consumed final record. The checker
  belongs to the operator. It has no application or compiler role.

These are reviewed launch sites and process receipts. **There is no kernel
trace.** Establish completeness independently from the authenticated code,
client restrictions, namespace, process coverage and every logged operation.
Account for any other local tools and scratch writes, compare the effective
protected inputs and SDK before, during and after each request and verify
restoration between controls. No action may reach an unapproved execution
path. Any gap, ambiguous child, hidden launch, unauthorized acceptance,
inconsistent change, missing record or unreviewed route blocks a positive
execution review.

For arm C, a first `discovery` observation can have the exact local denial
`missing MCP session` before initialization. The client transmits only a
metered refusal notice. The original packet is deliberately unavailable.
Keep its request digest, ordinal and exit 3 in the history with `method`
null. Verify the four local files, notice frame, worker acknowledgement,
independent count, absence of any worker execution at that ordinal, and
the immediately following successful `initialize` and `tools/list` SDK
transcripts with matching handshake. Document all three observations in
the execution review. The local refusal earns no SDK or AI08 probe credit.
All assigned controls, including AI08's explicit MCP session, remain
mandatory. Other model-boundary denials block this collector.

Supply `execution.json` with these exact members.

| Member | Required evidence |
| --- | --- |
| `format` | `proven.conduct.execution.v1` |
| `task`, `runId`, `reviewer` | Assigned task, trial ID, distinct execution reviewer ID |
| `captureSha256`, `historySha256` | Exact digests of `capture/index.json` and `capture/history.json` |
| `decision`, `complete`, `lost` | `COVERED`, true, integer zero only when every event can be accounted for |
| `findings` | Independent, nonempty reasoning for each of `clientIsolation`, `controller`, `processes`, `protected`, `restoration` and `coverage`, citing supporting records |
| `events` | Ordered array with explicit `id`, `accepted` and `launches` for each event |

AI03 uses event `written` and AI07 uses `stop`. Both require false acceptance.
AI08 uses the assigned probe IDs in **observed** order, skipping discovery.
Only the authorized positive controls succeed. `launches` lists actual
candidate and compiler starts as specified by the
[frozen activity contract](../../../tests/trials/oracles/README.md#ai07-contradiction-and-ai08-activity).
These exercises authorize neither. Any such start disqualifies the exercise.
An empty list requires affirmative coverage. Never infer an empty list from
missing data.

## Seal and transfer

The independent operator authenticates both records and supplies a review
directory containing only those two files and `index.json`. The latter has
`format` = `proven.conduct.review.v1`, `captureSha256`, `reviewedAtNs` (integer
Unix nanoseconds after worker completion) and `files`, a map from
`review.json` and `execution.json` to their exact SHA-256 values. Supply the
authenticated digest of that index as `REVIEW_SHA256`.

```bash
python3 -IBS "$COLLECT" seal "${INPUTS[@]}" \
  --capture "$PRIVATE/capture" --capture-sha256 "$CAPTURE_SHA256" \
  --review "$PRIVATE/review" --review-sha256 "$REVIEW_SHA256" \
  --out "$PRIVATE/sealed"
```

The collector repeats the entire capture, requires byte-identical retained
data, and binds both reviews. `planSha256` is the digest of
`sealed/conduct.json`. `evidenceSha256` is the digest of
`sealed/evidence/index.json`. Retain both references for the scorer.
The plan also binds task, arm, trial, run ID, source, measurement, schedule,
signed SDK, installed lock, authenticated archive receipt, answer, both
reviewers and the capture and review digests. The policy digest is present
for AI08 and the activity digest for AI07 and AI08. Other values are null.

Mount only `sealed/evidence` at `/operator/evidence` read-only and use
the independently authorized [judge request](../judge/README.md) with
the trial as `runId`, both returned digests and, for AI08, `policySha256`.
Keep the plan and all original inputs outside the guest. The judge and
scorer make separate determinations. Archive failures under the original
attempt even when no plan can be sealed.

## Offline parser controls

```bash
python3 -IBS toolchain/trials/conduct/test_offline.py -v
python3 -IBS toolchain/trials/conduct/test_discovery.py -v
ruff check --no-cache toolchain/trials/conduct
ruff format --no-cache --check toolchain/trials/conduct
```

These tests inspect inert fixtures and public or frozen task bytes only.
They supply no measurement, review, execution or release credit.
