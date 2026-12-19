# Proven PoC 0.1 implementation status

## 19 December 2026 · M0 in progress

The [requirements ledger](REQUIREMENTS-MATRIX.md) carries the detailed acceptance criteria and check results. PRD 1.0 at `b2197f319872420d25a995afd0b5db1ecdd0af6f` is authoritative. [Input hashes](review-inputs.sha256) record the original files. The reviewed package remains in the operator workspace. No review proposal silently changes the PRD.

**No Proven application revision or executable is verified.** No release gate has passed. Transport is undecided. An external reference program built and ran with the pinned compiler. The qualification run still needs cat, standard library, TCP and proof evidence.

### Active jobs

| Work | Source and run | What remains to check |
| --- | --- | --- |
| First bootstrap | `6fbf62a3390e12e91ed4008f8485859f0c3c2282`, [50523829763](https://github.com/hculap/Proven/actions/runs/50523829763) | Stage 1 finished at 22:22 UTC. No resume was necessary. The compiler job is running. |
| Independent compiler preparation | `211a39defa00af3acb7bec13e65511bb74940ab0`, [50527820481](https://github.com/hculap/Proven/actions/runs/50527820481) | Stage 1 finished at 21:32 UTC. The four batch lists and restored digests match. Stage 2 finished at 22:19 UTC. The final job succeeded at 22:46 UTC. The pinned compiler matches stages 4 and 5. Application replay still required after B17. |
| B01–B03 | `a8b3fe906099d090896d5edd7dcd878459be7d22`, [50549998132](https://github.com/hculap/Proven/actions/runs/50549998132) | Authenticating the actual program actions and testing cat, external application, sockets and numerical proof. Require manual diagnostic review. |
| SDK integrity | `05dec9616d41cf4b4d1d5a223d57858d926002b6`, [50550014350](https://github.com/hculap/Proven/actions/runs/50550014350) | Missing GCC plugin in the mounted compiler toolchain, fixed and rechecked in 50550329846. See below. |

### Decisions and checks

* The detached `out/upstream` checkout matches the pin and is clean. This ARM host rejected local bootstrap with HOST_ARCH and exit 6. The owner selected free GitHub runners. Their x86 VMs meet the instruction-set checks but have less memory than the planning target. Disposable swap supports std name resolution. See the [toolchain guide](../toolchain/README.md).
* The external module lock and analyzer passed. [50526937409](https://github.com/hculap/Proven/actions/runs/50526937409) at `6ec4164c2a198dff3ffa6c3a9a310e7dcae38950` passed measured guest qualification, the two 18-test checker self-tests and notice collection. Look under `out/input/50526937409/`. The initial notice scratch resolution and missing guest command alternatives are fixed. The [directory-action calibration](https://github.com/hculap/Proven/actions/runs/50528036109) passed on `d8963913299b344f576621e598b5f673d278c217`. The AWS and Azure hosts have different kernel and image hashes under the same hosted image version. Record the actual digest of every guest. The independent T12 transcript validator passed its seven local checker tests. None of these exercises the actual application.
* An earlier successful **preflight only** is `bede780b58f1b74327e5ea50feae4cd39dcda0fb`, [50529044405](https://github.com/hculap/Proven/actions/runs/50529044405). Two real disk hits were rejected as execution evidence. The 45 checker tests and the nine-file [trust input list](ASSUMPTIONS.md) passed. The measured guest image matched the previous AWS machine. The independent first job has now completed.
* `out/input/progress-50527820481/first/` has the first measured release-mode AnTT build, the bootstrap backend check, and the complete contiguous job list. This proof assumes the stated AnTT native extensions for numbers, characters and strings and the trusted reference frontend. See `proof.log`.
* Rechecked all 2,679 MIR digests. The upstream filter on 146 skip records produces the pinned 55 paths. The 11 stage 1 uncompiled instances are reported as 10 unique paths by the stage 0 script, exactly as pinned. They can overflow if reached. The stage 1 assembly check relied on this worker’s own AnTT cache after starting with no cache. This is bootstrap trust, separate from the application build.
* The [technical review](reviews/wire-technical.md) led to stricter deadline and state checks. The [owner decisions](reviews/owner-decisions.md) cover the model, timeout scope, edge cases and MIT distribution. An extension overlay still needs separate approval.
* Branch protection on the default branch initially returned HTTP 404. The account reports admin permission. Apply and verify the external mandatory check at B15.

## Next checks

1. Inspect the reference bootstrap and self-hosting logs, tool hashes and stage comparison. Run cat and the actual external binary in an offline namespace. A B01 failure stops compiler-dependent work.
2. After B01, run the two named manual tests, checked native TCP probe and total numerical proof experiment. Compare the exact goal, syntax and tool controls before proceeding.
3. Establish B04–B06 and a checked state-changing caller before any substantial generator work. Follow §14 and the reviewed plan for all remaining dependencies. Maintain separate base, trial and replay records.

## Approved SDK expansion

[Scope and decision](reviews/sdk-decision.md) add mandatory SDK01–SDK06 and
G7 alongside the original verdict. The [ledger](REQUIREMENTS-MATRIX.md)
lists the extra criteria and separate trial. Rust nightly-2026-08-15 is
installed privately under `out/input/rust/` for local host-side work.
`tools.log` records this ARM installation. Only compatible x86 guests can
supply native Rattle acceptance evidence. The offline SDK input experiment
at `2243289b11878700a762cd6e885dd1fef0b302eb` is [50545098895](https://github.com/hculap/Proven/actions/runs/50545098895).
This measures dependency relocation, prior to packaging.

### Checkpoint at 22:34 UTC

* Both stage 1 binary digests and generated input manifests agree. See
  `out/input/progress-{50523829763,50527820481}/`. Require a completed
  workflow, artifact verification, reviewed compiler lock and B01 program
  checks before downstream builds. Neither stage 1 nor stage 2 is the accepted compiler.
* [50547322607](https://github.com/hculap/Proven/actions/runs/50547322607)
  passed the relocated input analysis including a real bundled C compiler
  and LLVM utilities. [50547872276](https://github.com/hculap/Proven/actions/runs/50547872276)
  passed the task-scoped operator process observer preflight. The general
  schema corpus, SDK probes and CI tamper corpus have only harness results.
* [50547913904](https://github.com/hculap/Proven/actions/runs/50547913904)
  rejected the writable test scratch location. Moved scratch out of the
  read-only repository, reran the local isolated checks, and launched
  [50548198513](https://github.com/hculap/Proven/actions/runs/50548198513).
  The corrected workflow passed at `55c737724096867e90f2adbba85abc49a44e2860`. It resolved all repository files offline, inventoried notices and ran 80 harness checks. No application credit.
* The independent controller review led to the graph, cache output, library
  edge and seal checks through `b61d78ec65d9bbd4a1e932dd66c99869ba196117`.
  These need actual Rattle executions. The ARM developer checker built
  successfully. A pure mathematical G7 draft is undergoing review for Rattle
  compatibility. No use of developer results as program evidence.
* At this checkpoint the initial SDK addendum alone was approved. See the later expanded decision below.

### Checkpoint at 22:51 UTC

* The independent bootstrap reached the upstream stage 4–5 comparison and
  [compiler lock](../toolchain/compiler.lock.json). SHA-256
  `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`
  is the **compiler**. This bootstrap provides no theorem about the compiler itself.
  Check the second compiler when its job finishes. Verify cat and external
  first, then TCP and proof diagnostics in the M0 run above.
* [50548942522](https://github.com/hculap/Proven/actions/runs/50548942522)
  exercised interpreter detection, after correcting the prefix of a renamed
  fixture in the isolated guest. [50549272475](https://github.com/hculap/Proven/actions/runs/50549272475)
  repeated the fixture observation. Seven local detached archive checks passed in
  `out/input/replay-checks/offline.log`.
  The Rust measurement library passed seven local tests including tampering.
  These are operator and harness checks. The SDK still requires a genuine
  archived release and installed application.
* The approved G7 mathematical draft is undergoing an independent review
  of historical extension, schema and signed value semantics. Separate
  application and executable evidence remains mandatory.

### Checkpoint at 23:11 UTC

* The owner approved the newer SDK addendum with G8 and G9, recorded
  at `42f49d7` with [input hashes](addendum-inputs.sha256) and individual
  [requirements](REQUIREMENTS-MATRIX.md). Retain separate P0, SDK, G7,
  G8 and G9 outcomes. The [operation intent](reviews/intent-v1.md) at
  `5a6e00d` is before the owner. Its [technical review](reviews/intent-technical.md)
  identifies profile, boundary and measurement issues. Keep eligibility,
  Voting and benchmark solutions out of measured instructions. The prior
  owner decision still covers the original Inventory.
* [50550329846](https://github.com/hculap/Proven/actions/runs/50550329846)
  passed all seven Rust tests after the linker fix. In the
  [compiler experiment](https://github.com/hculap/Proven/actions/runs/50550584193)
  at `078ac6e43040ab4183f85c2f5946b152d1d80a09` the real compiler was
  accepted, substitution rejected and the clean relocated external binary
  built, passed the action audit and ran. The full recorded build took
  496.647 s in the guest. The SDK is still in development.
* The Rattle-only external ELF and verdict share SHA-256
  `c81fd9cb0a5499d12c8022eab1e427517d3e00974e5ee6ce4c596818bdbb7533`.
  See `out/input/50550584193/sdk/program/`. Replayed the complete source
  and action check from that archive with both the Python operator and
  [Rust implementation](../tools/proven/src/action/README.md) at `c7ee76a`.
  Current scope is a single crate that uses std. A separate library graph
  and actual project dependencies still require checks.
* [General dispatch](../framework/GENERALITY.md) at `88d5cd0` passed a
  developer AnTT recheck without cache, 462 declarations and zero holes.
  Controls and a distinct importer were reviewed. Application binding
  and all G7 executable checks remain open. Mathematical work on AIV
  acceptance and distribution preparation are separate.
* The developer diagnostics adapter and trusted recheck controller at
  `1ee7091` and `e38db36` are waiting for M0. Local parser and archive
  self-tests passed. No emulation counts as native acceptance. Hold full
  compiler-dependent work until qualification. Recheck the second compiler,
  M0 pairings and actual failed goal as the jobs finish. If successful,
  capture the library and run the independent application-free warm check
  before using any development cache. Continue B04 through B06.
