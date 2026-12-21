# Independent diagnostic purpose assessment

**The observed compiler launch is consistent with the native Rattle test trial.** In each unsigned installation the original index still has one gap at `check/432`. The process evidence and build records strongly support the purpose of that launch. They do not measure its transient executable bytes or final compiler arguments. The exercise exited `0`, the observer exited `6`, and all `1,329` pending events per session remain open. See `original`, `scope` and `directMeasurement` in the reports below.

## Subjects and reproducibility

| Independently replayed installation | Enrolled revision from the job and build receipt | Original purpose index SHA-256 |
| --- | --- | --- |
| [Current run 50879897637](https://github.com/hculap/Proven/actions/runs/50879897637/job/157059030271) · [report](review-current.json) | `a5bf7fa756cccee7e827ef1ac05725ed32321117` | `af47e51ca5b9b66254e08c61972eb185d856efc0a91db1263da5aac98e079e9a` |
| [Analog run 50872113723](https://github.com/hculap/Proven/actions/runs/50872113723/job/157028161818) · [report](review-analog.json) | `12b6335d7331775f4ab22aeffd2e98461e801b5b` | `02203d5b97b83f36a7478dc63306b0f985826b899591c2b896bedea5fee2f39d` |
| [Hold-out run 50886952420](https://github.com/hculap/Proven/actions/runs/50886952420/job/157083394913) · [report](review-holdout.json) | `81afd0439245150df060b26ec0698d33f8293041` | `3aaa815613c501a750d527188581160e4f0a088a3ef6d135317eeaf5d062f5c4` |

The [observer inventory](OBSERVER.sha256) was frozen before inspecting the hold-out files. Its SHA-256 is `765a9e3d86e7e14b50fd9844189f1ef0c4fda810c958638b5d2eaa276b8e58b1`. The hold-out used the same parser, rule profile, command checks and control suite. Its own enrollment supplied the subject identities. The expected gap had been reported in advance. This tests transfer to a separate capture, with no claim of blinded evaluation.

| Reproduction file | SHA-256 of exact enrollment bytes |
| --- | --- |
| [current.json](current.json) | `84c196c4966c84c9211bfd954a460a952b97ba26ecaa7e289e998e7dd86fc85d` |
| [analog.json](analog.json) | `49b17151615f552c21afe9c6836b3c2a69124507d4aded74239aa2eb22a247ed` |
| [holdout.json](holdout.json) | `7e21085b89f2683ef3b27752492ab3eb3b6471a34eb878043944f83aa7eb4e34` |

The [reproducer](README.md) consumes local copies supplied for offline review. For each installation it checked the Actions metadata, uploaded installed ZIP, compressed TAR payload and all `1,513` evidence files against `installed/checksums.txt`. It rehashed the controller sources, receipt, SDK lock, rule files, trial implementation and separately supplied Bazel data. The `subject` and `installed` fields preserve the relevant hashes. The supplied metadata and enrollments are inputs to this consistency review. No fresh network attestation, release signature verification, full portable SDK rehash, compiler rebuild or execution of captured code occurred.

## What was observed

| Evidence per installation | Finding |
| --- | --- |
| `exercise/events.perf`, collector, catalog and session compared with `events.jsonl`, observation and driver output | Independent decoding reproduced `29,158` selected task records with zero reported loss. The execution census separates `5,044` subject executions across `45` CLI invocations from the operator launch. |
| Original index, captured commands, metrics and spawn streams | All `36` Bazel roots, pending classifications by expected location and the original unmatched compiler input were reproduced. The pending-event ID digests in `coverage` differ across sessions. Counts alone cannot identify the events. |
| `check/link/dev/0/spawns.json`, retained graph and library lock | The earlier ordinary diagnostic records `11` compiler inputs and `1` output. The bootstrap copy, recorded runfiles, library and compiler locks agree on SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. The two uncached runtime actions are contracts and interface generation. |
| `check/link/dev/1/events.jsonl`, `launch.log`, `stdout`, `spawns.json` | Bazel finished building the target and requested the script via Bash with its runfiles working directory. The BEP shows only `6` internal actions. The execution log is exactly empty. The trial success line agrees with the script and the command returned successfully. |
| Raw process ancestry and mapping identities, summarized under `process` | Within each session `check/405` and `check/408` descend from process wrappers. `check/418` descends from `hello.dev`. They precede `check/432` and share the same executable path, device and inode with that event. There is no cross-session inode inference. |

The focus chain is the installed CLI, Bazel, Java, its spawn helper, Bash, the `hello.tests.dev` script running under Bash, then Rattle. The branch also contains the expected directory, lock, comparison, cache setup and processor-count helpers. The first file-backed executable mapping of a shell script identifies the interpreter. Independent script identification comes from the requested absolute path, BEP output digest, script reconstruction and captured runfiles. The post-build command explains why the compiler need not appear as a build action in the second spawn log.

## Reconstructing the trial

The reviewed Rust path is `tools/proven/src/engine/dev.rs` → `engine/invoke.rs::trial`. The test unit adds the `.tests` suffix. The cold path imports and measures the launcher and runfiles after execution in `host/incremental.rs` and `host/incremental/{capture,evidence}.rs`. The corresponding hashes are in the original index's `source.sourceBlobs`.

The protected `rattle/bazel/rules.bzl` declares the test variant and its manual development target. The observer expanded `dev.bzl` as inert text using the retained `program.json` theorem actions for the ordinary and test variants. That graph describes the program's build plan. The actual diagnostic target and invocation come separately from its own BEP. The test script reconstructed to `4,505` bytes, SHA-256 `5ab0aef9ecaac8dda91b0abe5539674c7e5b0e7aa6ab50062297d1363d9fa7cc`. Both values match the BEP output. The digest also matches the launcher and its runfile in `check/incremental.json`.

Each unit's `4,901` runfiles matched the reconstructed closure. Each contains `8` current application inputs, including the test witness, specs and proof sources. The `trial` fields bind the starter, generated tree, runtime and before/after inputs. The `prerequisites` and `upstream` fields bind action arguments, source trees, cold dependencies and restored library products. No individual parallel action was inferred from a timestamp alone.

The compiler's pinned `cli/src/arguments.rt` accepts `--trial` for the theorem step. `cli/rattle/src/{main,proofs}.rt` routes that selection to the prover. On this path `proving/prover/src/theorem.rt` skips linking the function proofs and adding static-start checks, and `theorem/checking.rt` skips machine-code assembly. The successful trial returns without producing the completed theorem. The reports record the five source hashes under `compilerTrialSources`. The captured CLI result is `CHECKED`, incomplete and non-strict, with no production proof, executable or publication in the run.

## Disposition and next hosted release

The existing SDK purpose-review procedure permits reconstruction using independently checked source, arguments and build inputs. See `toolchain/install-checks/README.md` under “Inspect application and helper launches” and `tests/sdk/observer/README.md` under “Purpose review”. The signed R9 review in `docs/evidence/sdk-r9/REVIEW.md` §SI04 used this approach for an analogous gap. Its decisions apply only to those earlier observations.

For this **purpose** question the retained evidence supports a native diagnostic interpretation. The exercise lacks a direct measurement of the transient compiler image at exec. In-place changes or inode reuse between observations cannot be excluded. Perf does not supply the child argument vector. The reconstructed script includes dynamic values such as the processor count. The current record cannot establish those values directly.

For the next hosted release, preserve the unmodified raw index and attach the independently reproduced diagnostic evidence to each session's separate purpose review. Require an authenticated reviewer and evidence for every pending event under the existing procedure. Leave any mismatch unresolved. If direct execution identity is required, add an independently reviewed capture of the actual executable through a stable file handle and of the scoped argument vector at exec. Bind it to the same process, event, invocation and observation, check coverage for short-lived children and record collection loss. Validate the additional collector separately before relying on its measurements.

Each [current](test-current.json), [analog](test-analog.json) and [hold-out](test-holdout.json) suite rejected all `67` in-memory controls for the stated reasons. Separate crossed-enrollment and crossed-subject invocations also refused. No result here grants approval, changes a prior decision, waives the original gap or earns CI, signed-release or proof credit.

