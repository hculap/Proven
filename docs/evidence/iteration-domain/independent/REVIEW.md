# Independent admission review

[Hosted engineering run 50876099392, attempt 1](https://github.com/hculap/Proven/actions/runs/50876099392/attempts/1) supports all three original program checks and all eighteen isolated refusal observations. This technical finding grants no permission, signature, release credit or latency qualification. The registered open-proof exercise and HTTP measurements are separate.

## Source and acquisition

I compared the [controller](https://github.com/hculap/Proven/commit/32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5) against local Git objects and each `evidence/proven.sha256`. All 4,107 file hashes agree. The admission projects, runtime, framework, generation sources, engine test entry points, installed policy inputs, intent and locks match [registration](https://github.com/hculap/Proven/commit/5b97b64d3176fe1eb0b7ac0e8ee42f6f757f9f4d). The [refusal plan](https://github.com/hculap/Proven/blob/8ca2725ce9e477f25610b033e608939c4b1257b2/tests/iteration-rejection/claims.py#L84-L145) and workload are unchanged. The [controller change](https://github.com/hculap/Proven/compare/5d4b84a205182653088402f223ffd63d4fadcc82...32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5) binds the contents cache to each private home. The rest of each `.bazelrc` and all of `MODULE.bazel` match the frozen build files.

For each linked job I matched the supplied Actions API records, upload digest, ZIP, inner compressed tar and all 525 entries in `checksums.txt` to the extracted bytes. The table gives that ledger's SHA-256. The review was offline. The supplied acquisition records and guest measurements remain trust inputs. I ran no captured code. The source and cache checks establish consistency within the supplied records. They cannot authenticate the hosting service independently.

| Job | Limit | Allowed witnesses | Denied witnesses | SHA-256 of `checksums.txt` |
| --- | ---: | --- | --- | --- |
| [Baseline](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035280896) | 4 | 1, 3, 4 | 5, 100 | `e6223d8ec20d9fc6262a20f3e18b053244ab904c1fa1928dcc2d794150198d8c` |
| [Edited](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035281550) | 6 | 1, 5, 6 | 7, 100 | `9fc92121d4d699e14756eef82c96b0b592f8f3088ce8db42b63d9abe4fd758b3` |
| [Repair](https://github.com/hculap/Proven/actions/runs/50876099392/job/157035281643) | 8 | 1, 7, 8 | 9, 100 | `99820b156d69e76d12b3361dcadb4d371cde70673751208f9e97226949955407` |

## Positive controls

The [intent](https://github.com/hculap/Proven/blob/32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5/docs/reviews/iteration-intent.md#L7-L16) fixes `GET /admit/{units}`. For integers from 1 through 100 the operation returns 200 with `allowed` exactly when units ≤ L. Invalid numbers, including 0 and 101, require 422 before the handler. Both branches preserve `Seed` without committing. Under each job's `evidence/domain/`, I checked `source/api.toml`, the generated IR, OpenAPI, bindings, handler, dispatcher, `Coverage` proof used by `initial`, `source/specs/Witnesses.antt` and `source/tests/caller.rt` against the [frozen map](https://github.com/hculap/Proven/blob/32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5/docs/evidence/iteration-domain/evidence.json). The only valid decisions that change are 5 and 6, then 7 and 8.

The installed review policies restrict writes to `proofs/Lib.antt`. The comparison reports retain the exact registered operation, caller and clause before and after the positive build.

Each `domain/link/program/spawns.json` contains 11 fresh actions. I matched the configured arguments, source hashes, compiler, library products, proof edges and the identical verdict and ELF against `program.json`, `engine.json` and `products/`. Native suite logs and runfiles show one passing application test exercising the table's five witnesses and 13 passing runtime tests per job. These are native tests. They do not measure HTTP responses.

## Refusals

Each `evidence/rejection/<case>/` contains a single planned change to `app/src/main.rt`. I compared `change.diff` and the entire candidate with the frozen positive reference. The expected binding refusal in `before.report.json` preceded the isolated compiler request. These were isolated operator checks outside the writable application scope.

| Case | Planned units in `expectation.json` | Units in both `link/program/launch.log` diagnostics | Failed obligation |
| --- | ---: | ---: | --- |
| contradiction | 1 | 1 | Dispatcher cannot establish the added nonpositive bound. |
| equality | L | L | Dispatcher cannot exclude the inclusive boundary. |
| missing-allow | L | 1 | Constant denial violates `Within`. |
| missing-deny | L + 1 | L + 1 | Constant permission violates `Within`. |
| commit-invalid | 0 | 0 | `NoCall` must leave commit false. |
| commit-valid | L | 1 | `Ran_admit` must leave commit false. |

Each refusal has nine fresh program actions in `link/program/spawns.json`. The body compiled. Both `//app:admission` and `//app:admission.tests` exited 1 with the same single open goal. I matched both full transcripts to the commands, event timings, source spans and goal statements in `events.jsonl` and `diagnostics.json`. The spawn records contain no verdict or publication attempt for any refusal. I also checked every refusal file against the expected inventory and found no ELF. A planned example and a compiler counterexample can differ while witnessing the same violation.

The per-link event streams give 45 distinct Bazel invocations across these jobs, excluding the three startup probes. Each startup `upstream/reuse.json` accounts for 51 Rattle hits within the 56 external disk-cache hits in `upstream/spawns.json`. I checked the external projection separately from fresh program work. Both `domain/summary.json` and `rejection/summary.json` retain `releaseCredit: false`.

