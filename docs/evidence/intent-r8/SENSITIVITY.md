# R8 independent sensitivity review

**Both unchanged controls passed. All 14 isolated edits caused the required proof failure.** I reviewed [run 50761926537](https://github.com/hculap/Proven/actions/runs/50761926537) at `7dde37421827058d57ae24aa291c838d573a4dab` as `codex-oas_tests`. The [case records](sensitivity.json) supplement the [R8 operation map](input-output.json). I read the original measurements offline without executing any captured program.

## Identity and method

I checked the compressed archive and all 1,123 indexed files against the measurement and member ledger. The source manifest agrees with the operation map. For each application I compared the source, generated files, proof and witness closure with the unchanged inputs. Each edited tree matched the [specified change](../../../toolchain/sensitivity/cases.py), including its preimage, changed files, location and full diff. I checked the initial binding result separately from the verifier outcome.

I reconciled the plans, executed commands, source and compiler digests, outputs, build status, transcripts and reported diagnostics. The 16 distinct program invocations account for 148 uncached sandbox actions. Each unchanged program had 11 successful actions. Each edited program had seven successful actions including body compilation and two failing theorem actions. Both the application target and its `.tests` validation target exited 1 in the theorem step. No edited build timed out, reached verdict or publication, or produced a service binary.

The [upstream checks](upstream-sensitivity.json) cover the initial library preparation and every per-case preparation. Each of the 17 logs contains 51 cached Rattle steps, four logic hash actions and the compiler action. I matched the 74 proof products and 179 dependency links in each log to the [library lock](../../../toolchain/library.lock.json). These counts exclude the local application and runtime actions.

## Unchanged controls

For both unchanged cases the verdict, published ELF, observed service and corresponding original R8 ELF agree. Each separately linked test invocation records 30 successful build actions and four runner or XML actions. The [operation map](input-output.json) identifies the checked initialization, concrete decision witnesses and histories, including the distinction between the seed and an arbitrary valid stock.

- **Inventory** recorded 21 exchanges across two sessions. The first 11 request and response pairs match the numbered [M3](https://github.com/hculap/Proven/actions/runs/50761926433) T04 cases byte for byte. The ten further cases check excessive requests on both products, an unknown product, exact depletion of 10 and 4, refusal against zero stock and readbacks of both products. I reconstructed the successive states and checked the final pair (0,0).
- **Echo** recorded 219 exchanges in one session. The schema and 218 subsequent request and response pairs match the corresponding [samples](https://github.com/hculap/Proven/actions/runs/50761926584) records byte for byte. The samples job also performed a final schema read.

## Required rejections

The case names below identify `inspected` entries under `inventory/` unless marked `echo/`. The last column gives the goal line in the edited generated `app/src/main.rt` unless another file is named. The case records keep the edit sites, renderer spans, goal identifiers and statement digests distinct. The binding column records the independent initial classification.

| Case | Check | Binding | Observed obligation or rejected term |
| --- | --- | --- | --- |
| `contradiction` | Require positive quantity and quantity at most zero | theorem | `dispatch` 188, `reserve-o-requires-clause-arg_r` |
| `equality` | Exclude exact depletion on each product | theorem | `dispatch` 188, `reserve-o-requires-clause-arg_r` |
| `branch` | Return insufficient stock for an unknown product | source | `reserve` 154, `returns-clause-decision` |
| `clause` | Remove the successful balance guarantee | projection | `dispatch` 196, `returns-clause-step` |
| `induction` | Remove the history proof and its connection to initialization | integrity | `initial` 14, `returns-clause-history` |
| `witness-link` | Leave the concrete coverage proof open | integrity | `app/proofs/Lib.antt` 12, `initial-returns-clause-examples` |
| `stutter` | Report a debit while keeping the old state | result | `dispatch` 196, `returns-clause-step` |
| `refusal` | Overwrite stock on an insufficient request | source | `reserve` 136, `returns-then-quantity-available-clause-reject` |
| `shared` | Substitute the initial invariant for the shared instance | theorem | `app/specs/Lib.antt` 784, expected `G7Instance init`, found `ValidStock init` |
| `route` | Skip the health route | coverage | `proven_scan_1` 319, `returns` |
| `handler` | Select reserve for a read | coverage | `proven_apply` 540, `returns-clause-applied` |
| `argument` | Replace the validated product ID | arguments | `dispatch` 196, `returns-clause-step` |
| `write` | Commit a state change on a read | result | `dispatch` 196, `returns-clause-step` |
| `echo/stateless-write` | Commit a stateless response | result | `dispatch` 84, `returns-clause-step` |

The first two edits produce the same dispatcher goal ID with different statements. The paired validation transcripts add exactly seven witness goals for contradictory bounds (`partial`, `first`, `second`, `excess`, `unknown`, `high`, `empty`) and three for excluding equality (`first`, `second`, `high`). I checked both transcripts and their statement digests. The shared-instance case is a rejected proof term. The witness-link case is a proof hole. Each is counted once for its specified purpose.

All 16 reconstructed case identities and outcomes agree with the separate operator replay pinned by `recheckSha256`. These results support the [SI02](../../POC-TRUST-SCOPE.md) and [G7](../../POC-SDK-SCOPE.md) controls and the corresponding T03 obligations. They show where specific changes lose verification. An open goal cannot prove impossibility. Wire observations remain tests. Mutation classification, protected qualification, installed behavior, trials and release decisions each require their own evidence. This review grants no authority.
