# Study admission for SDK 0.1.5

**Coordinator review on 20 December 2026.** The first [R2 experiment](../evidence/study-r2/README.md) and [R4 experiment](../trials/frozen/r4-benchmark.json) stand separately. R3 and R5 had no measured model roster. The R6 controller registers another complete roster on [the signed release](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.5-r6) and a separate fresh Voting trial. No result or repaired submission from an earlier version can fill a cell. R6 keeps the [approved intent](intent-v1.md), [owner decisions](owner-decisions.md), [technical review](intent-technical.md), [assigned tasks](../trials/briefs/) and [experiment protocol](../trials/experiment.md).

## Inputs and isolation

I compared the candidate from [50616100686](https://github.com/hculap/Proven/actions/runs/50616100686) at `64916fd78fb5caae1594e6f947affdd383a748bf` to the authenticated descriptor `bec7a14dc8d19f7fe4cfa6bf828f09645b772df2ceab6edbb9848cd0c34ebdeb`, SDK lock `a3deb0f5d49b21ad365ae5ef7943814781475f0f89331003822603b9b5c86695` and exact installed source. The registered trials use the signed CLI `da8dbb441143f9e4e26e4778d870b640e3296cd9fc2ae0eab7f3a973b158c77b`. Additional checks on the R6 release remain open. Study admission does not authorize distribution as a successful PoC.

[Model-free calibration 50619077449](https://github.com/hculap/Proven/actions/runs/50619077449/job/156192432944) bound the same source, public installation and two [diagnostic preparation targets](../trials/r5-preparation.md). The [preparation procedure](../../toolchain/trials/warm.py) applies to every assignment before readiness. It uses a separate Hello project. The transient home and cache end empty. The trial receives no proof, decision or participant project from preparation. T13 and T14 keep their original procedures.

I checked `out/input/study/signed6/authenticated.json` at `b2d7a5c1e052fe8231cd5d296237de2d560310ec866d9885e8d3a752ce66fce3`. The archive had 434 checked files, 22 transport records and eight successful SDK operations. Before and after SDK inventories matched `d4d7178749b54ee0c0253389eb9e41ee7765a7fee1712c5fc23f8c26d14956fc`. Both the warm-up reader and archive replay passed against those live records. Earlier R4 worker losses motivate the [resource observations](../../toolchain/trials/TELEMETRY.md). Their cause remains unknown.

## Independent reviews and controls

At [38ee2b1](https://github.com/hculap/Proven/commit/38ee2b1609638cc3e58310bdf86a9932b84d2d4d) I matched the two reviewers' independently supplied hashes to their decisions and to every reviewed package. Codex-interfaces performed the verification review. Codex-oas_tests performed the execution review. Both are AI collaborators. Each of the nine scopes changed only its command and SDK lock hashes relative to the reviewed R4 scope. Plan identities and review times changed as expected. The two written-only tasks have no execution grant.

| Evidence | SHA-256 |
| --- | --- |
| [Voting reviews](../trials/r6-voting/reviews.json) | `e5f8b14d40f43ca29ef2f302a7fa0644d3de71034b970598c6f64be4f2754878` |
| [Benchmark reviews](../trials/r6-benchmark/reviews.json) | `8655d1177b1eec0ef4232d074edb45c64e1e2e30327af85282b9c879b85233f7` |
| [Independent evaluator](../../tests/trials/oracles/) via `run.py --pin` | `01a663c3dcb90dbef39ed13edf429c7481d3fcbd9bd6cc08c14498555f75af1f` |
| Local controller test index, `out/input/reviews-general/r6/controllers/checksums` | `f14f68c9a8100e2c82e03347c0f089f6d18db2b4e1001f9192ef92d46551b923` |
| Artifact-dependent reruns, `controllers-live/checksums` | `b419ee8be8f1bc46dce6d8e3d6442722d3e41354fe4cecb5448c05f0bee4355a` |
| Live R6 calibration tests, `out/input/study/verify-warm6.log` | `be0342fdfa8816ad0c1b5d2723ed6d479310513e162eb07fcf10e0c88f3dc32f` |

The second controller index exercises the real R6 descriptor and local relay, an earlier client receipt for replay and an earlier installed test record for disclosure checks. These cover the five conditional checks skipped by the bare run. All task materials, role restrictions, evaluator pins and application criteria remain frozen. No active clock starts before schedule publication, operator review of the exact ticket and a successful probe on the assigned private pack. Preserve all first observations, failed issuances and interruptions. Keep client authentication and evaluator material outside each participant's view.
