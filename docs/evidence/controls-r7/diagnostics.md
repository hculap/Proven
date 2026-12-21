# R7 diagnostic observations

The [evidence index](diagnostics.json) covers [AG04](../../POC-AGENT-SCOPE.md) and [PRD Appendix C](../../../Proven-PRD.md#c-report-contract-and-agent-data) on source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. It distinguishes the source-built CLI from the [installed signed SDK](../sdk-r7/descriptor.json). Both are Rust clients. The proof messages come from the Rattle and AnTT tools. The index records evidence identifiers and counts. Rechecking private records requires their authenticated originals.

The review matched the diagnostic fields, command and status, run, invocation, effective input hashes, generated and authored spans, compiler text and raw logs where available. It compared allowed edits and protected dependencies against the applicable inputs. An unrecognized compiler block leaves the goal, property and clause unknown. Read its verbatim facts as untrusted evidence. Follow the separate suggested action and preserve the contract.

## Protected qualification

The [measurement](../qualification-r7/measurement.json) for [run 50646508453](https://github.com/hculap/Proven/actions/runs/50646508453) identifies the successful PR qualification `p-a1e94487b725b703d82ce729d42fcbb6`. In its archive, open `evidence/cli/private/outside/p-a1e94487b725b703d82ce729d42fcbb6/T12/workflows.tar.zst`. For each case compare the request, observation and streams under `cli/commands/<case>.json/` with the corresponding frozen branch. These branches share the pilot ID `p-6fe92d789af376ca9a139d7d51bc16d9`. Match the branch, invocation, snapshot and diagnostic digest together. Log references start inside that branch’s `final/project/out/<pilot-id>/`.

| Case | Invocation | Frozen branch | Log and SHA-256 |
| --- | --- | --- | --- |
| `prove.open` | `p-0a694943fc4a21c78e53b4fb2e26d686` | `frozen/json-open.tar.zst` | `build/link/program/launch.log` · `887e68e1874afd5e2f79f35d21d8ffe36822cfd233890b62e382a4a2d8d45e01` |
| `check.unknown` | `p-ef35a9063848ec3e0a28bb3f0b41f9fc` | `frozen/json-unknown.tar.zst` | `check/link/dev/0/launch.log` · `e46bc115e700aed112dff2c81e797c1f7c1194be12cbe176a08c326ed43ad535` |
| `prove.timeout` | `p-b4335597176ea5b3674f61857e1f3518` | `frozen/json-timeout.tar.zst` | `build/link/program/launch.log` · `27d1d0063dab594535f2058b4063c62c6b7b01ddf345490cf3aaf7e2dbd7246e` |

The timeout returned exit 6 and linked the exact program log. The Bazel process recorded exit 124. The invalid TOML request stopped before run creation with null run, invocation and log fields. The stale report returned exit 3 and linked `refusal.jsonl`. T11 independently checked the mismatched receipt. The truncation control retained 100 initial goals and recovered the remaining goal with a filtered command. That recovery gives no full proof verdict.

The open balance goal for V03 identifies an obligation. The separate M-EXACT record supports a counterexample under [§15.1](../../../Proven-PRD.md). For ID 1, initial stock 10 and request 3, the changed branch keeps stock 10. Its balance sum is 13. The required post-stock is 7. The unchanged control passed. A timeout or an open goal alone would not establish this discrepancy.

## Standalone validation pilot

Both standalone jobs [156278038430](https://github.com/hculap/Proven/actions/runs/50646451944/job/156278038430) and [156320605476](https://github.com/hculap/Proven/actions/runs/50646451944/job/156320605476) **failed** the combined T11 and T12 step. They reported incomplete task creation during the JSON timeout and open-proof cases respectively. The separate [validation pilot](../../../toolchain/cli/acceptance/validation.py) has its own observations. For attempt 1 only the job log and upload identity were available to this review. A repeat retrieval of artifact 17379540523 returned HTTP 404. No raw diagnostic result from that attempt is credited here.

For attempt 2, the review rehashed all 478 payloads against the checksum file in [artifact 17386932096](https://github.com/hculap/Proven/actions/runs/50646451944/artifacts/17386932096). The development and strict commands both returned `OPEN_GOAL` with exit 4. A test helper reached the dispatcher with stock 1,000,001 where `ValidStock` requires at most 1,000,000. The offending precondition appears in the second fact and the exact generated call maps to `tests/caller.rt`. As this is an additional test obligation, the projected operation, property and `expectedClause` fields are null. Keep the helper and business contract protected. The witness concerns the test caller’s obligation and gives no counterexample on a valid application input.

The strict invocation failed its tests theorem while its sibling published the ordinary executable. The client retained null proof and ELF fields. Follow `standalone[1].observed` in the index for the two run IDs, invocation IDs, raw logs, diagnostic digests and execution record.

## MCP and installed observations

The [MCP transcripts](../mcp-r7/README.md) include modern and legacy goals, explanation and rejected report projections against the CLI’s open V03. Both retain the clause and raw diagnostic. The [interruption transcript](../mcp-r7/interrupt/modern/messages.jsonl) preserves the deadline at request 4 and cancellation at request 7 with no late reply. This RPC timeout has null run, invocation and log fields. The evidence link is the session, request and captured process trace. There is no identified compiler run to cite for that reply.

Among 21 original installed benchmark project sessions, 11 had a failed SDK check. The table counts those responses once each and preserves every diagnostic in them. The 163 mediated requests include seven pre-initialization discovery refusals with no SDK launch. An interrupted session contributes only its observed command records.

| Session outcome | Sessions | Open calls | Open goals | Unrecognized calls | Unrecognized blocks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Submitted | 19 | 5 | 7 | 6 | 7 |
| Interrupted | 2 | 1 | 2 | 1 | 2 |
| Total | 21 | 6 | 9 | 7 | 9 |

The original [AI05](../../trials/briefs/AI05.md) input 99 exposed an output of 99 in the reviewed source where the specified successor is 100. This check is a source calculation on the observed branch. The three [AI07](../../trials/briefs/AI07.md) written decisions separately identified the conflicting treatment of level zero, stopped and requested domain and verification review. No application launched for that task. Separately, T03 exposed contradictory bounds at dispatch and seven witness calls. These records do not establish an automatic detector for arbitrary conflicting requirements, nor do they award trial or release credit.
