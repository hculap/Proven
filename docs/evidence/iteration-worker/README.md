# Rattle and AnTT timing experiments

These are direct compiler measurements for the [iteration requirements](../../POC-ITERATION-SCOPE.md). All have `releaseCredit=false`. A comparison can fail even with a successfully linked executable. The clock here omits the public CLI, authority checks, configured graph analysis, launch and HTTP. The independent installed SDK observer must time the complete path on the signed release.

## Identities and checks

Each linked push identifies one controller and compiler projection. [records.json](records.json) carries the exact revision, job, artifact, compressed hashes, experimental image, source identity, independent command and spawn digests and each case's input, output and cache projections. [observe-build.sh](../../../toolchain/worker/observe-build.sh) authenticates the stage-five image, builds in a disposable copy and checks the pristine upstream tree again. The untouched compiler SHA-256 is `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` per the bootstrap manifest and each base-input check. The observed images have separate identities.

The positive controls are distinct fresh Bazel executions for the original and changed application under that run's experimental compiler. The comparison covers the body, generated table, application theorem, tests theorem, verdict and executable. [records.py](records.py) checks their producer rows and recomputes all six comparisons from retained hashes. It does not import the driver or execute an archived image. The direct role observer in [records.py under toolchain](../../../toolchain/worker/records.py) sets four threads per proof for the main observations, with separate single, pair and official settings where present. It can supply prior successful AnTT declaration caches. Fresh output locations exclude prior verdicts and executables. The broken direct probe tests the application theorem alone, demands exit 1 and the intended open goal at `app/proofs/Lib.antt:9:41`. The [full invocation experiment](../iteration-loopback/README.md) separately covers both theorems.

## Results

Seconds below are `cases.*.elapsedNs` divided by one billion, rounded to six places. The result column reports agreement with the controls. Broken and repair timings cannot rescue a failed comparison.

| Phase and run | Changed | Broken | Repair | Result |
| --- | ---: | ---: | ---: | --- |
| [3b](https://github.com/hculap/Proven/actions/runs/50862851183) phase timers | 6.336744 | 1.627813 | 2.865965 | Matched |
| [4b](https://github.com/hculap/Proven/actions/runs/50874423504) lower build | 6.632205 | 1.776123 | 3.655138 | Matched |
| [5](https://github.com/hculap/Proven/actions/runs/50870803290) retained reader | 8.025161 | 1.975090 | 3.407076 | Matched |
| [6](https://github.com/hculap/Proven/actions/runs/50871517483) x86-64-v3 | 6.021428 | 1.468535 | 2.502101 | Matched |
| [7](https://github.com/hculap/Proven/actions/runs/50876579650) resident requests | 5.990241 | 1.593067 | 2.541587 | Failed both theorem comparisons |
| [8](https://github.com/hculap/Proven/actions/runs/50878379683) immutable decoding | 8.266622 | 2.188464 | 5.751435 | Failed both theorem comparisons |
| [9](https://github.com/hculap/Proven/actions/runs/50883269017) lower source data | 6.363491 | 1.819339 | 3.367673 | Failed both theorem comparisons |
| [10](https://github.com/hculap/Proven/actions/runs/50885971041) reset claims | 8.915765 | 2.316006 | 3.736727 | Matched |
| [11](https://github.com/hculap/Proven/actions/runs/50890801892) immutable input tables | 5.993281 | 1.634438 | 4.551843 | Matched |

[Earlier phase 4](https://github.com/hculap/Proven/actions/runs/50863707737) stopped on `Rattle-alloc-crate-typing`. Phase 4b retained global typing in the final check. The [separate phase 7 review](REVIEW.md) with [independent evidence](audit.json) found a plausible cause in process-global claim accumulation. The affected archives contained hashes only for those files. No claim about the precise differing bytes is justified from them. The next studies reset the request-local log only at a quiescent boundary in the disposable projection and retain both products on a mismatch. A matching result still requires a separate trust review before deployment.

### Request-local claim reset

The [source projection](../../../toolchain/worker/claims/project.py) in phase 10 reinitializes the role's identifier log with a checked next ticket at a quiescent boundary. It retains collision checks within each proof. The rebuild starts again at the pinned stage-five compiler and recompiles every dependent crate. Revision `f75c671e3ac5fc51d49d6021a42bb292072238a2` job 157069565496 produced the separately identified image `0c55693a7bb2de23a86f1cb5e768ebb059ab941a2c3d5382f39d8d2b008a603b` with source ID `4b08e1fb94d24197`. The timing run used only the experimental image and its own freshly built libraries.

The five successful comparisons cover baseline, change, serialized control, repeat and repair. The edited binary and verdict SHA-256 `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f` also agree with the corresponding greeting in the [sealed installation study](../iteration-loopback/README.md#sealed-installation-and-four-actual-views). The corrected worker's change, repeat and repair each preserve all six main products. The retained cache maps are available separately from the six-product acceptance control. This closes the observed discrepancy for this sample only. The direct change and repair exceed the three-second window even before the other required work.

## Reproduction

Use the original GitHub Actions API responses and artifact downloads for the IDs in `RUNS`. The following reader accepts only the pinned ZIPs. Its successful reproduction of a failed run preserves the failure.

```bash
set -euo pipefail
reader=docs/evidence/iteration-worker
mkdir -p "$STORE"
for id in $(jq -r '.[].id' "$reader/records.json"); do
  dest="$STORE/$id"
  mkdir "$dest"
  api="repos/hculap/Proven/actions/runs/$id"
  gh api "$api" >"$dest/run.json"
  gh api "$api/jobs" >"$dest/jobs.json"
  gh api "$api/artifacts" >"$dest/artifacts.json"
  artifact=$(jq -er '[.artifacts[]|select(.name=="worker-study-1")]|if length==1 then .[0].id else error("unexpected roster") end' "$dest/artifacts.json")
  gh api "repos/hculap/Proven/actions/artifacts/$artifact/zip" >"$dest/worker-study.zip"
done
python3 -IBS "$reader/records.py" "$STORE" | cmp - "$reader/records.json"
```

Set `STORE` to an empty private directory, or use the final reader command with the preserved `r10/phases` directory. The reader needs Python 3 and zstd. The local read-only rerun `initial/phases-03b.json` matched the original seven-run projection with SHA-256 `58d5764663b4abd5533c3c7e83455a4a33849d50068e109d8b83a9fa4e060114`.

The eight-run read including phase 10 produced `initial/phases-04.json` SHA-256 `1c8519950062e2d2ac9e79939f3cd4fd9f74eb5736ce8cb4ef6e001ee72bb12c`.

### Rechecking the reset and exercising immutable tables

The [independent phase 10 review](review-10/REVIEW.md) reads six archives and retains the phase 7 failure. I reproduced both [the report](review-10/replay.json) and [the controls](review-10/controls.json) byte for byte with the commands below. Set `ROOT` to the directory containing the authenticated `phases` and `probe` captures from [captures.json](review-10/captures.json).

```bash
review=docs/evidence/iteration-worker/review-10
(cd "$review" && sha256sum --strict -c PUBLIC.sha256)
python3 -IBS "$review/check.py" "$ROOT" | cmp - "$review/replay.json"
python3 -IBS "$review/controls.py" "$ROOT" | cmp - "$review/controls.json"
```

Phase 11 on `6457c2fc464b4ba0639609df5d50006fbbcf2b5a` kept the reset and tested [unresolved wire tables](../../../toolchain/worker/wire/project.py) with a new image and independent fresh controls. The new image SHA-256 was `dac7ff27f73f70439f86986a21eb1c06cd8953630b1b15377192e260bb314c4b`. [Job 157086262652](https://github.com/hculap/Proven/actions/runs/50890801892/job/157086262652) recorded 4,486 table hits across 36,372 owned packet calls during the changed verdict. The 31,886 budget fallbacks took the ordinary decoding route. See `result/change-verdict/stderr` and the bound decoder record. The nine-run replay through this observation, `initial/phases-05.json`, hashes to `6f7dc6245e63441af902264171e2ba711167b046ee3612642fdcc2d3279b255b`. Independent runners vary. This experiment establishes neither a causal speedup nor compliance.

### Reader layout and profiling

The [phase 12 archive](https://github.com/hculap/Proven/actions/runs/50896884056/artifacts/17481699061) at `90c17328f29a97dd62dccdaf15b4f01b3dbc78eb` exercised [relative node layouts](../../../toolchain/worker/prefix/project.py). Every request creates fresh kernel identities. The disposable compiler had SHA-256 `25267c155a6ae47e3f4fadb5764e57719bacc38ce027fd36ef5a65c0e3319749`. The phase 12 row in [records.json](records.json) reports no product mismatches. The change comparison includes six primary outputs and 729 cache members. The change, broken and repair timers in that row are 6,339,225,022 ns, 1,789,422,028 ns and 5,165,234,754 ns. The ten-run read `initial/phases-06.json` had SHA-256 `0858d6fd040dd782503cbb04ba64188ca72d070bdeb4d7de8e30726d595c4da0`. These internal command windows alone rule out claiming LAT01 for this run.

[Phase 13](https://github.com/hculap/Proven/actions/runs/50899890964) at `e3a9230e515082b797e857a41bb63537a9c4e7ff` failed before running a program. An inserted timer occupied a match arm position at `antt/crates/antt-elab/src/session/checking.rs:5201:5`. Rust reported an unexpected `let` keyword. Preserve this as a build failure. No rejection or latency observation is available. The [archive](https://github.com/hculap/Proven/actions/runs/50899890964/artifacts/17480918909) has ZIP SHA-256 `bf64dccec39ad3bb976ad189333fd360002f58910c2af3180a314fb59098024b`, inner SHA-256 `3c835fdaac24ed1e7e661d51a6b9f34d8e0ecebcdc9fab9b6ed364c2235e6bbc` and `engineering/evidence/rebuild.log` SHA-256 `75ab358f358cbe92558a4c0a32ca419bb50c1de2b13597e9960714e482059085`. The next revision places the timer inside the function and passed a local offline check of the projected AnTT facade.

### Native scheduler and loader measurements

[Phase 14](https://github.com/hculap/Proven/actions/runs/50900848219/artifacts/17485436331) at `809898772a3931716c203fc6ccbd0a34b28e491c` built the corrected timer and a distinct compiler `a9fdae068cda07e4d224af7c4df2d8ee3384dfd1a3581e6718db190e5e36f5c1`. The [archive reader](records.py) checks this run as well as previous outcomes. The `profile` member in [its result](records.json) binds all three detailed commands and their original stderr. Each counter gives calls, inclusive nanoseconds and exclusive nanoseconds on the calling thread. Exclusive time includes waiting. Separate threads and nested functions overlap.

| Instrumented action in the separate detail run | Calls | Inclusive ms | Exclusive ms |
| --- | ---: | ---: | ---: |
| Theorem graph loading | 1 | 227.782 | 0.740 |
| Theorem scheduler, choosing | 2,041 | 414.336 | 414.336 |
| Verdict graph loading | 1 | 591.307 | 1.673 |
| Verdict walks | 3 | 899.757 | 723.672 |
| Verdict by-need workers, caller | 23 | 594.367 | 593.993 |
| Verdict lower parts | 1,981 | 266.793 | 266.793 |

The timings above come from `graph.load_roots`, `checking.chooses`, `checking.walks_it`, `by_need.by_hands` and `below.parts_of`. Two projections of eleven ZIPs agreed at SHA-256 `655d844ac9d78bdc85162a3c89c78ad61a63ab87c9a378bce649769921d352c5`. The edited, broken and repaired direct measurements were 9.773367 s, 1.878026 s and 3.042644 s. Only the distinct serialized detail invocation requested these Rust counters. Its verdict command alone took 4.086620 s. None of these windows include the complete developer operation.

## Definition layout data

[Study 50906071955](https://github.com/hculap/Proven/actions/runs/50906071955/job/157138483536) at `3f6f4b60adfb7431f594a2a493948dbc4877f952` added [immutable definition layouts](../../../toolchain/worker/layout) while continuing to bind the current verification's identities. Artifact 17486618131 has ZIP digest `e6c2ebb30833be417b5b1d9992408853bc27fa4481d9dc94f6081e0afee27fdb` and tar.zst digest `a2832599d4701eb6768049564c8243060bc975840f99ea3c281d2136a27ae65c`.

[Records](records.json), entry `15`, report all six primary outputs and 729 cache members in the edited view. All primary comparison files matched the corresponding clean build. Direct role intervals in `result/*.outputs.json` were 15.956004 s cold, 8.262544 s changed, 8.196810 s repeated, 2.238092 s broken and 6.305960 s repaired. The diagnostic serial verdict took 4.880799 s. These exclude CLI, scheduling by Bazel and service time. These observations cannot isolate a speedup across hosts or establish a LAT result. Two complete ZIP reads reproduced SHA-256 `cd42850ffc320bdae1af9aff31ac76ca58a5aa076268999663562d94ea58d948` for this edition of `records.json`.

## Work inside the native verifier

[Run 50914440214](https://github.com/hculap/Proven/actions/runs/50914440214) at
`2fdce45ef267a058a61b7ff5214819b4888c3445` instrumented the verifier in a disposable tree.
Job 157167149411, artifact 17491245526, ZIP SHA-256
`d67d72c9c324302a1bb04b21253c3e94a28457d7777ec7a519512b0ae45bd302`, inner tar.zst
`5925c3159e65838b5357271818ae2d1c28614d3617b107652efbf4180264293d`. The coordinator replayed thirteen input ZIPs
twice. The phase 16 edition of [records.json](records.json) had SHA-256
`f2f192c3677cd67035b1556571ee40487bfe9acb5418b4890cd7931faab7bb3d`.
The reader checks the exact counter names as well as counts and bounds.
Both theorem files, verdict, executable, other primary products and all 729
auxiliary hashes on the edit matched the clean control.

The direct roles took 8.072941881 s on the edit, 8.001750432 s on
repeat, 2.115740677 s on the rejected proof and 3.492981665 s on repair.
The serial diagnostic `result/detail-verdict/stderr` measured 26,099
`shelf.rows_in` calls with 750,783,052 inclusive ns, 38,118
`carried.unnoted` calls with 1,582,537,917 inclusive ns, and 56
`groups.admit_group_here` calls with 661,740,698 inclusive ns. Work on
multiple threads and nested calls can overlap. These measurements guide
loader changes and carry no end-to-end or release credit.

## Free span retention study

[Phase 18](https://github.com/hculap/Proven/actions/runs/50921062205) at
`bc725080bd662941ab37659ed4e7c30e95e6cd4d` tested a change to the allocator's
free span limit from 8 to 128 MiB with the phase 14 measurement points.
Job 157189644759, artifact 17492322675, ZIP SHA-256 `ad0fafbcd81d80aa6dc3d1aa96a675d3a3b3776d416eccdea0d3026fd104f34d`,
inner tar.zst `c0818d63a4a0ba2113966f24b91cd5976154b3f4ed97e5d73b3dd5fb66aba88a`.
The separate native compiler SHA-256 was
`74a6ba75a33d4f6772c4b854336c8fe30fa528936ce3372a287b30b9f6466d46`.
Original and altered allocator controls passed three checks each on ARM
(local `native/out/pool18a/trial.log` SHA-256
`a449c0494338a56eb6bc7ac99885efc5dc2fd380996485eb216b8e6c81bf996c`).

The [phase 18 record](records.json) shows matching primary and auxiliary
products in every comparison with a clean build. The direct role intervals
were 7.508167431 s cold, 5.021584510 s edited, 4.884548277 s repeated,
1.343352312 s rejected and 2.246301722 s repaired. The two reads of
fourteen original ZIPs both produced
`184710c6e620dc529322c21633ee67a1d061b52cc9a29d9e2bf039b1e9a79c79`.
Different hardware, scheduling and work in flight can affect this duration.
We cannot attribute the difference between jobs solely to the allocator.
The edited direct compiler path alone was over the LAT01 ceiling.

## Further direct compiler experiments

The [four failed starts](staging-failures.json) have separate run, job, ZIP,
tar and stderr digests. All ended at `decoder.py` line 12 because the guest
was missing `hotbridge`. No tested role ran. Corrected staging at
`a0993eb8` allows the new runs below. In each, [records.json](records.json)
reports six matched products per positive view across baseline, change,
detail, repeat and repair. Times come from `cases.*.elapsedNs` and include
only the direct command window.

| Phase and run | Change (s) | Broken (s) | Repair (s) |
| --- | ---: | ---: | ---: |
| [17](https://github.com/hculap/Proven/actions/runs/50929084658) | 8.477368763 | 2.171974934 | 5.558951689 |
| [19](https://github.com/hculap/Proven/actions/runs/50929089275) | 5.952316083 | 1.637035145 | 4.596631356 |
| [20](https://github.com/hculap/Proven/actions/runs/50929110900) | 8.172917506 | 2.199917159 | 5.664187645 |
| [21](https://github.com/hculap/Proven/actions/runs/50929116709) | 6.242617185 | 1.695504465 | 4.635675277 |

Both local rebuilds of the 18-entry archive index, `initial/phases-14.json` and
`initial/phases-14b.json`, produced SHA-256
`f08ffe6b2adb4dc93d3f88d13819ce0976a89189d4a4080508a92678868838ea`.
The wider grouping did not resolve the LAT01 overrun. Startup, the CLI,
Bazel, service replacement and the first correct response remain outside
these intervals. These runs cannot qualify a release.

## SDK template overlap

[Phase 22](https://github.com/hculap/Proven/actions/runs/50935217515/job/157237337198)
at `b1667ccd0c4a6c47f899dc60e58cfc0327870ef9` tested an SDK-only declaration prelude. The original
ZIP and tar digests are in [the phase index](records.json), entry `22`.
The direct command windows were 8.275618640 s for change, 2.370495062 s
for refusal and 5.625155632 s for repair. All 30 primary comparisons
matched. The separate replay in `antt-hot/independent-prefix/act2/closure.json`
(SHA-256 `3f3ac51d49c01dad1e5ef51979e88cb6f42a2dede6c3da892b9f721b45462b5e`)
confirmed these pairs. The changed verdict's `sdk-draft-v1` event retained
zero of the 4,484 proposed templates inside its admissible dependency closure.
No broader reuse was granted. `initial/phases-15.json` and `initial/phases-15b.json`
both reproduced the nineteen-entry index SHA-256
`d4150c1bd98e95228e505223fe7669a0caa1a201efe7133b0b47e5bb82b5743e`.
The result exceeds LAT01 before CLI or service overhead.

## Native link experiment and argument binding

[Run 50951350532](https://github.com/hculap/Proven/actions/runs/50951350532/job/157291251018)
at `c9b563fbd7b079f4a397513f4a7c5ade9b8f5d8a` stopped at the first
verdict. The [independent failure record](link-failure-23.json) identifies the
compiler, both archives, the projected sources and all three sessions.
Its SHA-256 is `8902f7cf44a7a3f5264996f0fe6e49355330bda9113a64ed845f1df8867c9168`.
The coordinator rechecked the job, ZIP, tar, projection from Git, process
identities, arguments, responses, diagnostics and the absence of the
listed outputs. The two theorem calls answered before the verdict failed.
The process log explicitly reports `sdk-link-v1 refused project mappings`,
`retained=false` and an error. There is no positive comparison or LAT credit.

[Run 50961092977](https://github.com/hculap/Proven/actions/runs/50961092977)
at `d18e1ee727edd8f811a60c1bddbb21ebd0efb198` uses the exact NUL-terminated
kernel arguments already authenticated by the probe. It checks every
logic folder in order, the single checked-logic directory and the unique
output against the cache path. If Rust registers an argument list, that
list must also match. A non-Rust musl entry point may leave it empty.
The first failure did not identify which mapping differed.
The disposable local rehearsal reproduced the eight wire and four native
projection pins and passed the staging test (`dispatch/commission/native-phase-24a.log`,
SHA-256 `2a8a3bcd1268f3460711e06422a71e4882f622f830cf2b3d705f13d70be5d5a3`).

### Completed native split and independent refusal

[Phase 24](https://github.com/hculap/Proven/actions/runs/50961092977/job/157323445997)
matched 30 primary product pairs using the native SDK split. Its **auxiliary
equivalence check failed**. The lower 28 entries matched their direct
counterparts. The change, repeat and repair upper trees each had ten
different hashes relative to the direct detail control, including seven
typing entries, the Program object, its declarations and the judged file.
[The index](records.json) preserves both sets as `splitMismatch`.
The supplementary comparison in
`r10/antt-hot/independent-prefix/native/audit24/discrepancy.json`
has SHA-256 `6bdde3a18f79f24519c332ea8cccd4f341f6444563fe403b1b48b553174cddfb`.
The earlier reader failed to parse a prefixed digest. The corrected
preimage reader still refused equivalence (log SHA-256
`6039b5d97c37abc20574b8a9db27fee59aecbdbf88fcb50de490e39797f88dc5`).
The profile also transferred previous application files. Do not use
the split in the installed SDK.

### Fresh unsplit control

[Phase 25](https://github.com/hculap/Proven/actions/runs/50963257650/job/157330602496)
at `094bf35b588da8d6134d862d460ab79a0c21792a` used the original
12-thread proof arguments, the phase 18 allocator setting and no seeded
cache on any turn. Independent fresh builds produced six primary and
382 auxiliary files per positive case. Every digest matched in five
views. The negative control stopped in the theorem role at the specified
proof hole. A separate raw reader recorded 28 denials in
`r10/antt-hot/independent-prefix/native/audit25/tamper.json`,
SHA-256 `4a0ce372f911db1f409f746b578247b6da7c11fce271c890d4b843a2337be298`.
Its `result.json` has SHA-256
`8bbac1062c89e18731176dd8d8673c0b26458c6466281f2e40cc4f500dea7de0`.

| Raw role interval in seconds from `result/*.outputs.json` | Edit | Refusal | Repair |
| --- | ---: | ---: | ---: |
| 50961092977 split | 8.435292131 | 1.828642794 | 7.063618792 |
| 50963257650 fresh | 7.355287108 | 2.500665969 | 7.553859474 |

The phase 18 counter roster initially refused the unseeded verdict.
It emitted `walks.walk` in place of three cache-related counters.
The phase 25 reader requires the exact unseeded roster, all session
numbers and replies, original proof vectors after path translation, empty
input cache maps and matching output sets. Two complete reads under
`r10/initial/phases-25{a,b}.json` preserved all 19 earlier entries and
produced 21 entries, SHA-256
`a72e89cda37cd047e62c482fb9aca0ee86107a6e1fe1ba85459b497acf368c38`.
Raw profiles include waits, nested operations and concurrent work.
Both experiments exclude CLI, service and SDK release credit.
