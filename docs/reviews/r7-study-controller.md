# Study admission for SDK 0.1.6

**Coordinator review on 20 December 2026.** The [signed R7 prerelease](../evidence/sdk-r7/README.md) contains the [ordered capture correction](../evidence/intent-r7/README.md), [approved member-name change](r7-member-names.md) and [cleanup fixes](r7-scratch.md). These changes require a complete new roster on one SDK. Earlier [R2](../evidence/study-r2/README.md), [R4](../evidence/study-r4/README.md) and [R6](../evidence/study-r6/README.md) observations stand. No response, participant, submitted implementation or score carries forward.

## What was admitted

I checked [the approved intent](intent-v1.md), [the separate owner decisions](owner-decisions.md), [technical review](intent-technical.md), [study protocol](../trials/experiment.md), [assignments](../trials/briefs/) and the [frozen evaluator index](../../tests/trials/frozen/manifest.json). On [811603b](https://github.com/hculap/Proven/commit/811603be525efdde633c4bcaf483c54d6192af98) I matched all 18 reviewer documents to the separately supplied SHA-256 values from the verification and execution reviewers. Each of the nine reviewed packages binds its own assignment, allowed edits, SDK, private expectations and unchanged protected fixtures. AI03 and AI07 are written-only tasks. No application result was granted.

| Input | SHA-256 |
| --- | --- |
| [Signed descriptor](../evidence/sdk-r7/descriptor.json) | `88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024` |
| [Voting pre-start reviews](../trials/r7-voting/reviews.json) | `444ecd9a0d3045cc8cacc970a0de44a739de1d2e58f8b0d1b612c9043574b22a` |
| [Benchmark pre-start reviews](../trials/r7-benchmark/reviews.json) | `3766e832e1ab8cfb54311adc261dc46c1027d668f1c0c7a8991db01315279e63` |
| [Independent evaluator](../../tests/trials/oracles/) via `run.py --pin` | `01a663c3dcb90dbef39ed13edf429c7481d3fcbd9bd6cc08c14498555f75af1f` |
| Controller test index `out/input/reviews-general/r7/accepted.sha256` | `9160e905494012e9879623a02c67fbc35a966b0e80ab67061536bc3a8022708c` |
| Signed calibration tests `out/input/study/r7-admission/capture-checks.log` | `bb8e9eab8e34647d50535efc50a239a15d91a8d6eeed4feaa4b6936104e3304c` |

The controller index covers 224 checks in 25 suites using the signed R7 lock, historical R4 client and R6 event records, and exact installed source. The first test harness used a mismatched client pin and an incorrect environment name. I matched the retained client to the R4 receipt and corrected the input names. The isolated filesystem hid package metadata and mapped root ownership differently. The unmodified Ubuntu projection suite subsequently passed with package metadata and real ownership in a network namespace. The original failures and reruns remain in `out/input/reviews-general/r7`.

## Model-free checks before measurement

The [calibration](https://github.com/hculap/Proven/actions/runs/50650339449/job/156290273095) used SDK source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb` and an empty project on a fresh worker. Both [preparation targets](../trials/r5-preparation.md) passed before readiness. The 434-file archive includes 22 transport frames for five direct SDK calls, three MCP calls and six lifecycle frames. All eight calls succeeded. I checked the archive against the client transcript and reran all 11 release-import, preparation and archive tests. The SHA-256 of `out/input/study/r7-admission/live/authenticated.json` is `185293ada48c73ee61818dffdb5a4a312af421f6720b2b62240af6f0b2729868`.

I kept the original seeded trees in the [two diagnostic pilots](https://github.com/hculap/Proven/actions/runs/50651187020). Each used exactly one check. Neither pilot requested a model response.

* [AI04](https://github.com/hculap/Proven/actions/runs/50651187020/job/156292922032) returned exit 4 with `OPEN_GOAL` for `LeastUpperBound`. The two unresolved obligations were `returns-then-x-y-clause-least` and `returns-clause-least`. The pilot receipt is `7cab6ead85a3293c437fb36126d04d63531a8bdd61ec9c2dcff2523949c86f32`.
* [AI05](https://github.com/hculap/Proven/actions/runs/50651187020/job/156292922142) returned exit 4 for `returns-then-n-eq99-clause-exact`. At 99 the original handler returns 99, while `Successor` requires 100. Only `bodies/advance.rt` is editable. The pilot receipt is `55f8f9ba1ce631709dc026af76545ba2e5a8d7be3001a02a1cffd5560b7c1476`.

Both receipts are in `out/input/study/pilot7-benchmark/<task>-proof/authenticated.json`. Each includes the source digest of the supplied assignment. Initial diagnostic details and oracle results remain outside the participant workspace.

## Scope of decision

The measured activities are one fresh Voting conversation and thirty fresh benchmark conversations under the [published protocol](../trials/experiment.md). Keep the client, model setting and relay identical. Freeze the seed, order, assignment digests and limits before issuing the first assignment. Retain the first outcome of each cell and assess the exact submitted bytes independently. No helper may repair a participant submission. T13 remains a separate experiment requiring its own successful protected prerequisite and reviews.
