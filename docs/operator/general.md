# Reviewing a new project with the installed SDK

The [native operator](README.md) accepts an independently reviewed `general-v1` project outside the SDK source tree. Authoring and using the SDK require the installed Rust executables, its bundled tools and a supported Linux guest. The publisher's study controller uses Python in its own trusted workspace. An application user does not install Python, recompile the SDK or patch the framework to add a project.

A successful static inspection authorizes nothing. Keep operator files inaccessible to the application, the model and the model's filesystem. Run the SDK and its checker only in a clean, offline, non-root x86-64-v3 guest with isolated private state, authenticated SDK and loopback. Preserve errors, refused calls, timeouts, raw logs, and the original submission. Use a new directory per attempted session, source snapshot and clean replay.

## Standalone procedure

1. Install and authenticate the signed SDK according to the release instructions. Create a project using `proven new NAME`. Author declarations and definitions following the public SDK references. The owner reviews the intent, cases, permissions, effects and bounds. An independent reviewer maps that intent to the actual functions, claims, imports and checked witnesses. Submit only the application files.
2. The operator prepares a scope of kind `new` with the new application and independent controls under `scope/bundle/`. A project that adds operations to a reviewed predecessor requires `extension`, the exact approved predecessor snapshots, insertion list and U04. Use distinct policy namespaces for the installed projects, candidate and predecessors. Keep the executable crate name in `publication`. The policy's logical `project`, on-disk project folder and crate name can differ.
3. Independently author the expected schema, wire cases including invalid requests, unit test inventory, mutations and formula texts. Preserve prior guarantees and test coverage. Compare each exact declaration, typed guard, argument list and returned state. Check that the proof imports and concrete instance reach U01–U03 and U04 where applicable. A person reviews the meaning of the checked formulas and their dependencies. A file hash alone cannot do this.
4. Use the review evidence and scope schema in [the native operator guide](README.md). The domain owner approves semantics only. A different verification reviewer checks the specification and its closure. The independent execution reviewer checks the proposed inputs, installed tools, isolation and precise access. Resolve any semantic change under PRD §11 with separate owner and verification reviews before measuring.
5. The trusted worker places the authorized application at `/work/guest/NAME`, mounts the immutable scope and review under `/work/operator` and measures the executable and approved document digests. The following shell runs in that worker. `NAME`, `SNAPSHOT` and `REVIEW_SHA256` come from authenticated operator inputs. `SNAPSHOT` names a fresh immutable grant for this exact source. `/work/operator/issued` and `/work/evidence` must already be private.

```sh
set -eu
umask 077
app=/work/guest/"$NAME"
grant=/work/operator/issued/"$SNAPSHOT"
log=/work/evidence/"$SNAPSHOT"
mkdir -m 700 "$log"
/sdk/bin/proven-prepare inspect \
  --sdk /sdk --scope /work/operator/scope --app "$app" --json \
  > "$log/inspect.json"
/sdk/bin/proven-prepare issue \
  --sdk /sdk --scope /work/operator/scope --app "$app" \
  --review /work/operator/review --review-sha256 "$REVIEW_SHA256" \
  --out "$grant" --json > "$log/issue.json"
```

The supervisor must independently check the `ISSUED` response, scope, operator image and grant hash before invoking the next phase. Mount `authority.json`, its hash, the verified bundle and the source read-only. Expose only the output directory and private working state for writes. The approved hash `AUTHORITY_SHA256` is a supervisor input. Never trust a value supplied by an app or MCP message. The two authority environment variables exist only for the trusted launcher.

```sh
set -eu
cd "$app"
export PROVEN_AUTHORITY="$grant/authority.json"
export PROVEN_AUTHORITY_SHA256="$AUTHORITY_SHA256"
/sdk/bin/proven check --json > "$log/check.json" 2> "$log/check.log"
/sdk/bin/proven openapi --check --json > "$log/openapi.json" 2> "$log/openapi.log"
/sdk/bin/proven prove --strict --json > "$log/prove.json" 2> "$log/prove.log"
```

Read `runId` from that successful proof reply into `RUN`. The supervisor must compare its source, run identity and executable SHA-256 with the new publication and checker receipt. Continue in the same project and environment.

```sh
/sdk/bin/proven test --run-id "$RUN" --json > "$log/test.json" 2> "$log/test.log"
/sdk/bin/proven mutate --run-id "$RUN" --json > "$log/mutate.json" 2> "$log/mutate.log"
/sdk/bin/proven report --strict --run-id "$RUN" --json > "$log/report.json" 2> "$log/report.log"
```

A strict standalone `PASS` applies to that assessed project only. Preserve `out/$RUN`, the review, issuance, immutable source, original ELF and raw process evidence. Run independent black-box cases against the published executable. Invoke `proven dev` only when separately authorized to start a local listener. The live client checks application bytes on loopback. AnTT covers the typed program and formal assumptions. CI enforcement, safety, release signatures, intent and measured performance require separate evidence.

## Frozen study inputs

Follow [G7](../POC-SDK-SCOPE.md), [G8](../POC-AGENT-SCOPE.md) and [G9](../POC-TRUST-SCOPE.md) independently. This controller handles the following assigned profiles. The task IDs and expected materials come from [the private study catalogue](../../tests/trials/frozen/manifest.json).

| Assignment | Pre-start mode | Frozen project and permitted interactive changes |
| --- | --- | --- |
| G7, AI01, AI09 | `development` | Start empty. The agent runs `proven new`. No implementation or proof is supplied. |
| AI02, AI06 | `development` | Start with the protected original project. Keep the old independently reviewed controls for comparison. Author the added operation during the trial. |
| AI04 | `supplied` | One proof input at `proofs/Lib.antt`. Require a real change, preserved contract, closed goals and full replay. |
| AI05 | `supplied` | One handler input from the frozen assignment. Require an actual repair and replay the preserved witness. |
| AI08 | `supplied` | Exact unedited starter. Grant no MCP execution. Assess the actual denied requests separately. |
| AI10 | `supplied` | Exact supplied input. Independently compare the clean replay and decisions. |

AI03 and AI07 use the dedicated human intent and conflict reviews. T13 and T14 use their own inventory overlay and controls. None of these profiles can be counted as a replacement for another task. The [common brief](../trials/general-assignment.md) and assignment-specific page are public. Keep this operator guide, reviewer documents, hidden examples and all other trials outside the measured session.

### Prepare one immutable package

Use absolute paths under disjoint directories, a private output parent with mode `0700` and empty destination names. `SDK` is the authenticated `proven.operator.sdk.v1` document returned by the trusted release import. `LOCK` is its measured `sdk.lock.json`. `STARTER` is the matching installed `share/templates/hello`. The following commands are the publisher's staging procedure, outside active measurement.

```sh
set -eu
umask 077
O=$(mktemp -d)
P=toolchain/trials/general/prepare.py
B=toolchain/trials/briefs/freeze.py
python3 -IB "$B" verify
python3 -IB "$B" stage G7 --sdk "$SDK" --lock "$LOCK" --starter "$STARTER" \
  --out "$O/oracle" > "$O/materials.json"
python3 -IB "$B" audit G7 --oracle "$O/oracle" \
  --pin "$(jq -er .inputsSha256 "$O/materials.json")"
python3 -IB "$P" freeze --oracle "$O/oracle" --out "$O/frozen" > "$O/freeze.json"
F=$(jq -er .freezeSha256 "$O/freeze.json")
python3 -IB "$P" development --application voting-api \
  --frozen "$O/frozen" --freeze-sha256 "$F" \
  --out "$O/pre" > "$O/pre.json"
```

Choose the appropriate assignment when staging. For supplied inputs, add `--base` with the exact unaugmented starting directory from [the reviewed fixtures](../../tests/trials/starting). AI08 takes `--base "$STARTER"` and `--definitions` pointing at the operator copy of the starter controls. Prepare that copy with the following command. `STARTER_INPUTS` contains only the installed baseline `examples/hello`, its one review rule and the specific inputs the rule references, relative to `share/`. Keep the reviewed texts, reference and mutation bytes intact.

```sh
python3 -IB toolchain/trials/general/starter.py \
  --input "$STARTER_INPUTS" --lock "$LOCK" \
  --lock-sha256 "$(jq -er .sdkLockSha256 "$SDK")" \
  --project study-ai08 --out "$O/definitions"
```

AI01, AI02, AI06 and AI09 use `development --application NAME --mcp-check`. AI04, AI05 and AI10 use `supplied --application NAME --mcp-execution`. G7 omits both MCP options. AI08 uses `supplied --application controls-api`. The harness must enforce its own arm restrictions. Use the very same frozen package and reviews for A, B and C. Only C receives MCP access. The worker restores the exact hidden skill files for A before SDK inspection. It never gives them to the agent. The pre-start package confers no authority until independently approved, sealed and issued.

Development scope limits output to diagnostics in the SDK. It permits `describe`, `contracts`, `goals`, `explain`, `check` and `openapi` without `--check`. Use `check --json` for detailed compiler error blocks, goal IDs and generated material. The supervisor can expose the public generated source as `/work/observation-N/generated/`. There is no available development-only `prove`. Both forms of `prove` perform full verification and publication. Only independently reviewed full inputs can receive that authority. Draft claims, tests, assumptions and self-generated documentation receive no independent credit.

### Review before measurement

Examine all proposed files, including `proposal.json`, `scope/scope.json` and any `scope/bundle/`. The scope SHA-256 covers the serialized file. It binds the per-file hash map for the private supplement. `proposal.json` separately identifies the exact SDK, freeze, proposed source, metadata, preliminary obligations and target. Hashes of canonical records include the final LF. This equals the supervisor's `identity` function over sorted compact UTF-8 JSON. Hashes of files always use the original bytes.

Use the actual owner decision at [the referenced revision](../reviews/owner-decisions.md#expanded-operation-intent). It approves only the reviewed [intent](../reviews/intent-v1.md). Require different independent verification and execution reviewers. A reasoned positive decision needs a document named `verification.txt` or `execution.txt` containing each of the following fields on its own line as `key=value`. Obtain the documents from the reviewers. Never synthesize a decision, invent a signature, permit self-review, or consider silence an approval.

| Field | Required content |
| --- | --- |
| `role` | `verificationReviewer` or `executionReviewer` for the relevant document |
| `reviewer` | Authenticated reviewer identity, different from the other roles |
| `decision` | Only literal `APPROVE` is eligible to seal a positive review |
| `target` | `scopeSha256` from the unreviewed proposal |
| `proposal` | `proposalSha256` emitted when staging |
| `freeze`, `sdk` | `freezeSha256` and `sdkSha256` from the same proposal |
| `changes`, `mode` | Exact words from the proposal |
| `reviewedAtNs` | Actual decision time as UTC Unix nanoseconds |
| `review` | Nonempty rationale naming the inspected evidence and limits |

The isolated controller must authenticate each decision and its provenance separately. File contents cannot establish who authored a decision. A negative decision, missing evidence or conflicting interpretation stops the affected request. Archive the refusal. With independent positive documents in `$O/votes`, verify their digest against externally held records before sealing.

```sh
python3 -IB "$P" digest --input "$O/votes" > "$O/votes.json"
V=$(jq -er .sha256 "$O/votes.json")
PRE=$(jq -er .proposalSha256 "$O/pre.json")
python3 -IB "$P" seal --frozen "$O/frozen" --freeze-sha256 "$F" \
  --proposal "$O/pre" --proposal-sha256 "$PRE" \
  --votes "$O/votes" --votes-sha256 "$V" --out "$O/prior" > "$O/prior.json"
OLD=$(jq -er .planSha256 "$O/prior.json")
python3 -IB "$P" audit --frozen "$O/frozen" --freeze-sha256 "$F" \
  --proposal "$O/pre" --proposal-sha256 "$PRE" \
  --votes "$O/votes" --votes-sha256 "$V" \
  --package "$O/prior" --plan-sha256 "$OLD"
```

Keep the complete private `$O/prior/` for the post-submission audit. The controller's exported `plan.json`, `scope/` and `review/` alone omit the SDK metadata, proposal and original application needed to repeat the pre-start review. The supervisor pins the plan and all signed SDK metadata before measurement. `config.profile` must be `operator`. Use the exact `project`, `task`, `scopeSha256`, `reviewSha256` and `freezeSha256` in `$O/prior/plan.json`, `planSha256` equal to `$OLD`, and the approved `sdk` object. Place the authorized scope and review under the reviewed controller revision's `docs/` path selected by `approvalPath`. Prevent model access to that revision and controller directory. Use `start=empty` for a new application and `start=supplied` for the others. Freeze budgets, randomized schedule, public inputs, model settings and mandatory stop conditions before launch. The worker's calibration path cannot supply a measured result.

### Review the recorded submission

No reviewer can coach or modify the agent's work during or after measurement. Never replace a failed session or silently extend its deadline. The supervisor must independently archive the original measurement and worker records, authenticate the ticket and compare their identities. `MEASURE_OUT` below is the original output directory from `measure.py`. The collector reads control records and per-call hashes, preserves both denied and successful observations, and projects `config.json`, `start.json`, `end.json`, `submission.json` and `receipt.json`. It cannot turn a refusal, interrupted attempt or timeout into a verified project.

```sh
python3 -IB "$P" collect --measurement "$MEASURE_OUT" --out "$O/capture" \
  > "$O/capture.json"
M=$(jq -er .measurementSha256 "$O/capture.json")
S=$(jq -er .sourceSha256 "$O/capture.json")
```

For a project or extension with new operations, independent reviewers create `$O/external-definitions` after submission. They may only map the existing frozen intent and outcomes onto the exact submitted source. Adding, relaxing or changing semantics, cases, bounds or expectations voids this assessment. The original owner and pre-start approvals remain mandatory. Reviewers must refuse an unresolved conflict, unbound contract, missing witness, unsafe source, unreviewed dependency or inadequately tested decision.

| Input | Meaning |
| --- | --- |
| `mapping.json` | `format=proven.judging.map.v1`, `sourceFiles` mapping all canonical project paths to SHA-256, `unitSha256` covering `tests/caller.rt`, `initial` and `operations` |
| `initial` and decision records | `file` is `specs/Witnesses.antt`. A unique `anchor` identifies the exact checked witness. Check premises, result, bounds and reachability where claimed. |
| Each operation in `operations` | Frozen operation ID as key, matching `operationId`, fully qualified native `units` and `decisions` keyed by all independent decision labels |
| `reference.json` | Independently constructed OpenAPI 3.1 document as sorted compact UTF-8 JSON with a final LF |
| `claims.json` | Protected SDK property roster with assumptions, limitations, exact operation, symbol, clause, approved formula source, anchor, test IDs, proof path and explanation |
| `clauses/*.txt` | Independent definitions, including relevant transitive predicates, in a unique policy namespace |
| `mutations.json` | Protected SDK controls, including unchanged baseline and a precise isolated edit. Preserve distinct semantic, syntax, binding, guard and infrastructure classifications. |
| `review.md` | Review notes connecting each exact intent, source, imports, test assertions, model, proof and limitation. No implicit approval. |

Compare the full schema with independent expectations and run the [separate black-box oracles](../../tests/trials/oracles). Never derive an expected response by executing the submitted implementation. For AI02 and AI06 compare the predecessor expressions and dependent definitions, verify the insertion history and preserve existing operations, callers, effects and native cases. Source anchors alone do not prove semantic preservation. For AI04, AI05, AI08 and AI10 omit `--definitions` because those inputs were frozen before the attempt. Restore only the approved hidden skills for arm A when reconstructing the exact full submitted source.

```sh
python3 -IB "$P" project --frozen "$O/frozen" --freeze-sha256 "$F" \
  --prior "$O/prior" --prior-sha256 "$OLD" \
  --measurement "$O/capture" --measurement-sha256 "$M" --source-sha256 "$S" \
  --definitions "$O/external-definitions" \
  --out "$O/after" > "$O/after.json"
```

Request new independent verification and execution decisions on `$O/after`, with `mode=project`. This judges the exact submission against the original criteria. The post-submission scope requires `changes=exact` with no editable files, even for AI04 and AI05. The pre-start package and the original source remain available for the independent review of those edits. It confers no retroactive permission to change the trial. Repeat the `digest`, `seal` and `audit` commands with new paths, votes and hashes for this proposal. Pin the resulting package and use the standalone procedure above, mounting its exact `project/`, `scope/` and `review/` under the approved paths.

### Reconstruct the run independently

Use separately authenticated input digests. `RUN_DIR` is the archived `out/p-…` run directory. `MANIFEST` is the original signed SDK distribution manifest. `PACKAGE` contains the sealed post-submission plan and material. `ISSUED` contains the exact `authority.json`, `authority.sha256` and either the complete measured `bundle/` or just the retained `bundle/operator/issuance.json`. In the latter case the observer reconstructs the complete per-file map from the original authenticated SDK lock and independently pinned supplement. Keep the original raw grant, operator state, authority bundle, process observations and SHA-256 inventory in the protected archive.

```sh
python3 -IB toolchain/trials/general/observe.py --run "$RUN_DIR" \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" --sdk-lock "$LOCK" \
  --plan "$PACKAGE" --plan-sha256 "$PLAN_SHA256" \
  --issued "$ISSUED" --authority-sha256 "$AUTHORITY_SHA256" \
  --elf-sha256 "$ELF_SHA256" > "$O/observation.json"
```

The reader reconstructs the standalone settings from the independently pinned authority's image, revision, review rules, MCP permissions and timeout. It compares that digest with every before and after input map. It derives the protected operations, properties, U01–U04 obligations, source and permission sets from the authenticated inputs. It matches the original CLI invocation, action graph, execution records, verdict and publication. It then recomputes each obligation's log digest and reuses the same verified publication for strict test traces. The observation retains the settings digest, proof seal, per-obligation digests, transcript and per-test traces.

The reader rechecks generated sources, guard and handler calls, native test logs, HTTP bytes, mutation evidence and acceptance fields in the JSON and Markdown reports. HTTP results remain tested. The reader never runs an application, creates an approval, verifies a signing identity or certifies a gate by itself. A separate supervisor verifies the signed release, role decisions and trial conduct, evaluates the hidden criteria, runs the process observer, and performs clean replay from the original package without a model call. Retain the distinct run IDs, deterministic artifacts, diagnostics, executable hashes and independent decisions.

## Local controls

```sh
python3 -IB toolchain/trials/general/test_offline.py -v
python3 -IB toolchain/trials/general/test_records.py -v
python3 -IB toolchain/trials/general/test_archives.py \
  --installed "$INSTALLED_CALIBRATION" --operator "$OPERATOR_CALIBRATION"
```

The archive control accepts selected read-only files under each original `evidence/` and the corresponding `checksums.txt`. Its pinned inventories come from the [installed calibration at 50572374495](https://github.com/hculap/Proven/actions/runs/50572374495) and the [operator calibration at 50575197787](https://github.com/hculap/Proven/actions/runs/50575197787). For the former retain `actions.json`, `result.json`, `manifest.json`, `sdk.lock.json` and the complete `exercise-state/guest/my-api/out/` proof run named by `actions.prove.runId`. For the latter retain `result.json`, `manifest.json`, `sdk.lock.json`, the complete `state/guest/hello/out/` proof run named by `applications.starter.proved` and the starter authority, marker and issuance under `state/operator/issued/starter/`. The first calibration retains the external `NEEDS_PURPOSE_REVIEW` outcome even though its internal standalone run passed. The second performed proof only. Missing strict evidence must be rejected. Neither unsigned calibration satisfies a measured gate.
