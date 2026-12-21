# Independent admission implementation and SI03 review

**I support the three exact admission rules and the single diagnostic edit for installed testing.** The checked logic matches the owner’s decision in `docs/reviews/iteration-intent.md:5–16` at `d5dadfbb71593b5e9b9f07364feb2c52d3388dab` and the independent expectations in `docs/evidence/iteration-study-r9/INTENT.md:5–15`.

I compared the prior Inventory baseline `eb28db19e760a4a5729c2cd87b154959b521aa1c`, native study `a2ed0e123604788828d994ea78ed4d950971d9b1`, protected rules `2406c36ad25abd7a776ac94405370cd5eaddec9d` and installed registration `5b97b64d3176fe1eb0b7ac0e8ee42f6f757f9f4d` offline. I read Git objects and retained records without executing project code. The [evidence map](evidence.json) identifies the files, actions, jobs and exact hashes.

## Semantic comparison

Admission adds a separate application. Inventory, the runtime, generator, shared framework and host selection and formula code are unchanged. Each view retains its own source tree across the study and both later pins. Between views only `bodies/admit.rt`, `specs/Contract.antt`, `specs/Witnesses.antt` and `tests/caller.rt` change. No file is added, removed or moved between views.

| View | Inclusive limit | Checked true | Checked false | Study job |
| --- | ---: | --- | --- | ---: |
| Baseline | 4 | 1, 3, 4 | 5, 100 | 156967290874 |
| Edited | 6 | 1, 5, 6 | 7, 100 | 156967290733 |
| Repair | 8 | 1, 7, 8 | 9, 100 | 156967290117 |

For GET `/admit/{units}`, `api.toml:4–17` fixes the inclusive u32 range 1–100, a boolean `allowed` field and no state access. The witnesses come from each `tests/iteration-domain/<view>/specs/Witnesses.antt:4–18`. The false-to-true differences are exactly 5 and 6, then 7 and 8. This follows from the inclusive formulas over 1–100. Both outcomes occur under the checked premises. `state/EmptyState.rt:5–12` and `proofs/Lib.antt:8–9` require initialization, invariant and coverage.

Under `evidence/domain/candidate/app`, `src/main.rt:40–63,204–230` requires only valid typed arguments for `admission::admit`. The protected `limit` clause binds `WithinLimit` to `Within a.now result`. The implementation uses `a.units <= L`. In `specs/Lib.antt:95–140,181–194`, the result must equal `Decided record { allowed = leb x.units Threshold }`. Pinned `antt/lib/native/src/Bool.antt:13–14,22–23` equates this test with natural-number ≤. The model repeats the formula, so its reflexivity proof alone cannot validate intent. I compared the actual body and both predicates with the owner’s rule. The `Within` digest stays constant. Its protected `specs/Contract.antt:7–11` dependency binds each different threshold (`tools/proven/src/host/model.rs:70–116`).

Invalid typed input yields no call. A valid call preserves the argument. Both paths preserve the empty state and never commit. The technical schema route also never commits. See `specs/Lib.antt:135–140,432–448` and `src/main.rt:293–320`.

## Native evidence and remaining checks

For [run 50856660266](https://github.com/hculap/Proven/actions/runs/50856660266/attempts/1), I matched each supplied ZIP, inner archive, 157 payload files and 3,972 tracked Git blobs. In each `evidence/domain/link`, the queries and spawns agree on 11 fresh program actions under `checked=off`. The bodies and theorem feed the verdict. Publication copies only that verdict. Each ELF matches its verdict and test program receipt. Separate harnesses passed one application dispatch test and 13 runtime tests. The study reused upstream artifacts.

`toolchain/cli/share.py:26–29,61–112` and `toolchain/trials/release_import.py:559–610` bind 39 source and 15 policy files while preserving the Hello starter. The coordinator’s four staging checks cover unsigned fixtures (`toolchain/iteration/controls_tests.py:49–109`). Only `toolchain/cli/inputs/reviews/iteration-repair.json:20–24` permits the exact `proofs/Lib.antt:9` replacement of `specs.witnesses` with `?`. The expected file SHA-256 is `d4798cece0f4cd176dd76e4a1dc38021952926f4370f19d1c832bd18ad5cc45b`. Installed selection compares complete snapshots (`tools/proven/src/host/policy.rs:227–258`, `tools/proven/src/host/model.rs:180–224`).

**Still unobserved on the signed SDK.** Check exact policy selection, rejection of the open goal without fresh publication, and repair. Exercise exclusive comparison at equality, changed imports, local self-approval and contradictory or missing cases under SI02–SI03. Verify live ELF identity, GET results including HTTP 200 with false above the threshold, invalid captures including 0 and 101 returning 422 without a handler call, and exact OpenAPI bytes. These observations remain separate from the native typed proof.
