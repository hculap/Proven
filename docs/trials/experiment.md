# SDK autonomy experiment

## Independent variables and freeze

Use [the signed release](../../release/RELEASE.md), [the approved intent](../reviews/intent-v1.md), the [private evaluator index](../../tests/trials/frozen/manifest.json) and the [staging procedure](../../toolchain/trials/briefs/README.md). The [operator](../../toolchain/trials/campaign.py) binds inputs in one private schedule per experiment before any active clock starts. Record its SHA-256 separately. No scheduled cell may be replaced. The separate [T13](t13-scope.md) and [G7](briefs/G7.md) assignments do not contribute a benchmark cell.

Use the same pinned client, tool host, relay, model ID, reasoning effort and subscription for all 30 independent cells. The model service may roll backend revisions behind an identifier. No stronger version claim is made. The measured profile uses one trial per cell and describes these observations only. Every client starts with an empty session, no history or memory, a private project, an inaccessible operator tree and a network-denied command sandbox. Commands outside the defined interface convey no privileges. Each cell has its own new hosted worker and user cache. The signed SDK contains the same pinned compiler and library material. There is no candidate or previous cell's action cache.

All arms share [the environment instructions](environment.md), AGENTS.md, CLAUDE.md, public SDK documentation and project bytes. In A the operator hides all skill directories from both discovery and reading. In B and C the installed skills are visible. Only C has MCP access. The AI08 transport supplement applies only in C. The hidden materials in A are restored byte-exact outside the participant workspace before assessment. Inputs, skill visibility, capability differences, order, model profile, original files, semantic scope and reviewer decisions are recorded separately. Keep executable decisions outside the model session. No coaching, solution hints or intervention are permitted.

Generate and record one 256-bit seed before start. [The independent comparator](../../tests/trials/protocol.py) orders each task-arm key by the SHA-256 of its canonical seed and key tuple. Issue consecutive batches in that order. Each worker is isolated. Record actual queue, install, start and completion times. Concurrent work can change wall-clock start and finish order inside a batch. Do not infer a speedup or general reliability from these samples.

## Limits and failure handling

Per [the frozen campaign settings](../../toolchain/trials/campaign.py), the benchmark gives each client 9,000 active seconds, 40 combined verification attempts and 250 SDK requests including discovery. The separate Voting assignment allows 15,900 seconds, 65 attempts and 400 requests. The [T13 protocol](../../Proven-PRD.md#111-independent-agent-trial) fixes 7,200 seconds and 30 combined attempts. Its SDK call ceiling is 400. The request meter counts each submitted check, prove, build or dev request including filtered or refused requests. Shell operations and SDK requests have separate observations. Host startup and installation happen before the start receipt. Active time includes client initialization, command transport and verifier execution. The worker and controller both enforce the bound. A command in flight receives no extra model time.

Retain the first outcome. No retries, replacement cells, changed budgets, model handoffs, edited solutions or analyst repairs are allowed. A lost worker or interruption before measurement is recorded as unavailable. Preserve timeout, client failure, malformed exchange, infrastructure failure, incomplete output and test failure separately. A failure at the wrong layer never counts as a successful refusal. A read-only answer can succeed only by independent assessment against the frozen rubric. If a service interruption prevents a complete paired comparison keep the missing cell in the denominator, state the reason and withhold the gate. Finish all unaffected cells. Preserve the active clock and original logs even on failure. Token counts are client-reported. Unknown costs and metrics remain null. Never estimate an individual subscription call's cash charge from token totals.

## Execution

Run the following from the clean pinned controller checkout. Use absolute paths on a trusted host and a fresh private directory for all staging and decisions. Each reviewer writes an independent record over the exact proposal, including its scope, freeze, SDK, changes and mode. No command in this procedure creates a positive review. An operator must review the source, isolation profile and formulae first. The approved scope and review package alone may be copied into the worker's external registration directory. The subject cannot see that directory.

```bash
umask 077
P=toolchain/trials/campaign.py
python3 -IB "$P" capture --group "$GROUP" --sdk "$SDK" --sdk-sha256 "$SDK_SHA256" \
  --lock "$SDK_LOCK" --installed "$INPUTS" --out "$STAGED"
python3 -IB "$P" seal --prepared "$STAGED" --proposals-sha256 "$PROPOSALS" --out "$REGISTERED"
```

After committing the reviewed registrations under `docs/trials/`, make another clean checkout. Use the same reviewed command paths for the client and relay. For the separate Voting experiment, select `voting` instead of `benchmark` in the group variable. Issue only the next unstarted contiguous slice of the precommitted order. The ticket creator writes a local commit. The publishing operator must match that digest to the review before pushing it. Run the offline isolation probe before starting any client.

```bash
python3 -IB "$P" launch --prepared "$STAGED" --registered "$REGISTERED" \
  --reviews-sha256 "$REVIEWS" --sdk "$SDK" --starter "$INPUTS/examples/hello" \
  --binary "$CLIENT" --link "$RELAY" --seed "$SEED" --out "$CAMPAIGN"
python3 -IB "$P" batch --schedule "$CAMPAIGN/schedule.json" --schedule-sha256 "$SCHEDULE" \
  --offset "$OFFSET" --count "$COUNT" --previous "$PREVIOUS" --out "$TICKET"
TOOLS=(--ticket "$TICKET" --trial "$TRIAL" --pack "$CAMPAIGN/packs/$CELL.json" \
  --binary "$CLIENT" --link "$RELAY")
python3 -IB toolchain/trials/measure.py "${TOOLS[@]}" --offline --out "$PROBE"
git push origin "$CONTROL":refs/heads/ci/proven-studies
python3 -IB toolchain/trials/measure.py "${TOOLS[@]}" --out "$OBSERVATION"
```

Store public tool events and messages, measured usage, timestamps, terminal state, raw observations, worker identity, SDK before and after, exact source diff, hashes and logs with each cell. The isolated subscription client alone can access its sign-in. No credentials or private reasoning enter the project, tools, experiment archive or reports.

## Assessment

Link the client receipt and hosted raw records by the trial, starting revision, protocol, input, and per-call digests. Independently validate the final files against the frozen expectations. Authorize a separate verification job only over that immutable submission after review. Replay the application with the same signed SDK and a clean state, with no model. Use the private checks and [independent oracle](../../tests/trials/oracles/) to assess the observed responses and OpenAPI. Record all refusal layers and any false acceptance. Require a second clean replay for G7 and a clean reference comparison for AI10. Report all arm results, paired counts, costs and missing comparisons separately from the proved properties and the P0 release decision.
