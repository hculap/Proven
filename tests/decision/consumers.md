# Proposed AG05 controls for real acceptance paths

**Status PROPOSED.** Run this matrix separately from [private protocol
tests](README.md) and controller unit tests. It requires the installed
product, both independent MCP clients and the externally required CI check.
A missing entrypoint, missing positive or unobserved action leaves the
corresponding row open.

## Independent arrangement

Freeze the reviewed SDK and application, external checker pin, operator
policy, canonical dependency graph, grants, test roster and expected
effects before starting. Use isolated, disposable, credential-free workers,
read-only reviewed inputs and private evidence storage. A separate observer
records actual process launches, output identities, file changes and the
times that an artifact, report, service or merge status becomes usable.
Never give the candidate control over the observer, a checker path or a
test switch. Keep all staged changes and failures out of production.

For every applicable cell below run a valid control, a single isolated
fault and a restored valid control. Use distinct invocation IDs. Repeat
fresh-build and existing-artifact paths, including a previous successful
run left in storage. Correlate each invocation with the selected stage and
its freshly consumed receipt. Also verify the absence of the forbidden
effect. Recording an error while allowing the effect fails the cell.

| Real consumer | Expected gate and observable effect |
| --- | --- |
| CLI `new`, `openapi`, `check`, MCP `proven_check`, CI preparation | Stage 1 before each write, generator, candidate or verifier action. Denial prevents that action. Creation first checks destination collisions. Reauthorize a complete snapshot after generation. Filtered diagnostics and OpenAPI output cannot confer a verdict. |
| CLI working report and MCP `proven_describe`, `proven_contracts`, `proven_goals`, `proven_explain`, `proven_report` | Stage 2 for authorized observation. No execution or promotion to a fresh acceptance. Keep stale or incomplete material explicitly marked. Trusted failure reporting remains available. |
| CLI `prove` with and without `--strict`, `build`, `dev`, MCP `proven_prove`, CI build | Stage 1 before execution, stage 3 before exposing or reusing the checked artifact. Check publication digest and actual launched image. A failed gate leaves the prior artifact untouched and unusable as a new success. No ready event or launch after refusal. |
| CLI `test`, `mutate`, MCP `proven_test`, `proven_mutate`, CI tests and mutation | Require the current stage-3 artifact and an action grant for execution. Mutation additionally needs the passing unmodified baseline. A selected suite remains diagnostic. Isolated trials cannot overwrite the baseline. Avoid requiring a mutation result before starting the trial. |
| CLI `report --strict` and protected CI acceptance | Stage 4 for the complete chosen profile. Require T01–T12 for B15 and the independent nonempty roster for a standalone profile. A refusal produces diagnostic reports with no accepted status or passing merge check. |
| External native and public release jobs | Require stage 5 for original native FULL and stage 6 for the expanded result. Exercise each job's actual final decision. Distinct outcomes must survive a public-only refusal. Keep signing and lower-stage results independently authenticated. |

Stage numbers and roles follow [protocol v1](../../acceptance/README.md),
commands follow [PRD §07.1](../../Proven-PRD.md#071-cli-and-exit-codes),
[SDK](../../docs/POC-SDK-SCOPE.md) and [G8](../../docs/POC-AGENT-SCOPE.md).
Exercise both app-root and explicit app selection, CLI text and JSON, MCP
tools discovered over stdio through both clients, and each required CI job.
Reject any unauthorized extra tool or alternate path to acceptance.

## Substitutions at each consumption point

1. Remove the checker mount. In another run substitute a different reviewed
   executable while retaining the external pin. Separately replace the local
   binding alongside the ELF. Verify refusal before execution of an
   unrecognized file. A caller-supplied path or local approval has no effect.
2. With the genuine checker pinned, use an operator-controlled test observer
   outside the application to suppress, delay past deadline, truncate, append
   to or duplicate the private response. Exercise nonzero exit, stderr,
   missing final evidence and a stopped checker. Keep fault timing and raw
   observations. An exit zero without a usable result grants nothing.
3. Replay an earlier positive response for an identical input and stage,
   change only the stage, exchange concurrent request replies, then change
   either raw challenge field. Try a saved receipt after process restart and
   again after a review revocation. Require a fresh private decision and
   successful consumption for every action. Preserve valid peer outcomes.
4. Change one independently measured input, policy, checker identity, alias,
   permission, project, operation, revision or proof between decision and
   use. An execution grant over one snapshot cannot authorize a second.
   Reproduce the six `host-*` discrepancies from [the protocol suite](README.md)
   using real source graphs, insertion records, logs, subjects or replay.
   For an unused link, attempt to supply the extra role at the controller
   boundary and require canonical construction or refusal.
5. Substitute a verified handler with an equivalent different symbol, hide
   an import, move induction to test-only code, drop a required role from
   both offered checks and traces, or supply an assumed, open, filtered,
   skipped or stale row. Exercise an overlapping extension and a redirected
   old route. Reject before crediting the affected graph, proof or test.
6. Exchange verdict, publication, running ELF, instrumented subject, parent
   run, clean reproduction, SDK package or test transcript independently.
   Include identical parent bytes with a different SDK and identical
   application bytes from another project or run. A matching digest of one
   file cannot replace the rest of the lineage.

Require the fault to reach the intended boundary. If the operator cannot
observe or inject an exact fault without changing the product, record that
cell as blocked. A model of the command or a stubbed successful checker
does not close the cell.

## Evidence to compare

Keep the reviewed matrix, pre/post manifests, command and argv, MCP
transcripts, actual protected CI job identity and merge decision, observer
events, hashes, stdout, stderr, status, both report formats, and controller
files listed in [the integration contract](../../tools/proven/src/checker/README.md).
Record the expected and observed cause for each fault, including any
failure before process start. For a consumed decision match stage, raw IDs,
checker and invocation identities, receipt record digest, remeasurement
and exact effect. Confirm the external observer sees the same sequence.

Check all simultaneous causes with exit priority 6, 3, 2, 4, 5 from
[§07.1](../../Proven-PRD.md#071-cli-and-exit-codes). Distinguish tool failure
or timeout, stale evidence or policy denial, bad manifest, rejected proof,
and failed tests. An expected policy rejection cannot pass through an
unrelated crash. Compare normalized decisions, goal IDs and artifacts
across clients while retaining independent run and timing information.
Authenticate complete logs and failures outside the candidate workspace.
