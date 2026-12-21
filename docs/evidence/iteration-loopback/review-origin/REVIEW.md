# Independent relay and compiler origin comparison

The derivative matches the recorded executions. Engineering scope only. The wrapper invokes a compiler per action. Neither this run nor the derivative roster establishes an authorized persistent worker, proves that particular cached declarations were consumed, or gives release or latency credit.

## Inputs and procedure

I checked local API snapshots and every retained archive member against the coordinator-supplied ZIP identities. See `result.json` under `captures` for the job, artifact IDs, ZIP and inner tar digests, snapshot hashes and coverage. I used the supplied acquisition evidence offline and did not contact the service.

* Prior iteration-cost 50869296119, job 157011614837 at `ac63a22be7bdb05ce792017c37b93f9ee51362e0`. The `iteration-cost-1` ZIP is `71e2e336088c115ad780282116bb9a99dd19db5da43e616debf1c4a375e6a329`. All 140 payload files matched.
* Candidate iteration-cost 50910203295, job 157152653978 at `91a2d707cb76dd04bed77e617a59c4a4a1868fd3`. The `iteration-cost-1` ZIP is `fb2ede79afd4e8967ddfc780704716a8eff8160598900b0f6ab069ea8239769d`. All 148 payload files matched.
* Separate ticket build 50908240245, job 157145920815 at `215f214aaef7036cbd1443308ec26e43ef2bd4fb`. The `ticket-rebuild-1` ZIP is `dd06383d54fd837ccd433d9261dcd474d27940152cbb2b860c7eca8f9b06231c`, with 30 files. The `ticket-engine-1` ZIP is `aab606d2f38544529f6866bea312a0ed0dba2abb33b952b85762c66d3087d1e2`, with the one worker executable.

The offline reader imports only Python standard library modules and uses the local Zstandard decoder. It reads no outputs as code. Given the retained run directories and the matching driver files, replay with

```sh
python3 -IBS review.py "$prior" "$candidate" "$build" "$driver" > replayed.json
cmp result.json replayed.json
```

The four roots are `probe/9`, `probe/50910203295`, `ticket/50908240245` and `toolchain/iteration/driver`. The derivative is beneath the build root, separate from the archived build. The local isolated replay is `/bin/bash --noprofile --norc sandbox`. The reader itself has SHA-256 `6385cb785ce2d74d1adf29f9eb685de0db12eafa3b3f8a45c57f15bb20d40593` and `result.json` has SHA-256 `598565b5ed8ab5edc3006cb430f1def91919d55200dcb30742c0e8f7550eba8e`.

## What the evidence establishes

Both probes agree on the installed SDK before and after the probe, including lock `9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc`. The relay scripts differ only in the compiler assignment. The signed compiler is `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. The separately projected compiler measured in the candidate control package is `19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f`. It matches the actual build payload and the engine identity. `ticket-build.json` matches the engine, build receipt, source ID and final projection. The hash and name pairs in `claims.sources` match `projection.sha256`. Signed SDK identity does not transfer to the added compiler.

Every action query has SHA-256 `d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16`. Its 750 planned actions per query exceed the executed subset. For each probe I matched all 78 recorded spawns, including 69 native scopes, to this graph and the derivative. The reader reconstructs inputs from the transitive dependency sets, checks arguments, execution identity, current producers or unchanged lower outputs, ordered input indices, declared and actual outputs, and the build-event outcomes. It checks all eight app input digests against the corresponding phase manifest and checks the separate BUILD.bazel pin. Successful verdict and publication action digests and sizes agree with one another and the build-event target. All recorded spawns indicate actual sandbox execution. The wrapper separately carries AnTT data under the experiment.

| Phase | Spawns per probe | Native per probe | Different product hashes across probes | Matching cache files | Candidate build ns |
| --- | ---: | ---: | ---: | ---: | ---: |
| cold | 60 | 54 | 78 | 382 | 560737675908 |
| changed | 5 | 4 | 4 | 411 | 7431339203 |
| broken | 3 | 3 | 2 | 244 | 2752323956 |
| repair | 5 | 4 | 4 | 411 | 4965276044 |
| control | 5 | 4 | 4 | 382 | 8181255981 |

Source for every table cell is `result.json` under `after`, `comparison` and corresponding `before` rows, derived from raw phase spawns and build records. These elapsed times cover the probe build command. They exclude the separate graph query and do not measure an edit through a successful HTTP response.

* Cold verdict and publication both record `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. The edit changes `specs/Lib.antt`, `src/main.rt`, `src/openapi.json` and `src/witnesses.rt`. Both probes' changed, repaired and unseeded control builds record `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f` for both verdict and publication. All these recorded targets are 316480 bytes. These are execution-log and build-event digests. The ZIP does not independently supply each app product as a raw ELF to rerun or examine.
* The broken snapshot changes only `proofs/Lib.antt`. Both the app and test theorem actions fail in each probe. Each stderr reports the hole at `app/proofs/Lib.antt:9:41` twice, once per theorem. Only `.rtb` and `.rtg` primary app products are present. No successful theorem, verdict or publication is recorded for that snapshot. The partial cache files carry no success claim.
* On every positive phase the app `.rtb`, `.rtg`, production theorem and test theorem differ between compilers. Cold lower products account for the remaining differences. All varying products retain their original sizes. This includes `.rtg`, which is absent from the probe's `verified.json` output summary. Equal lengths do not establish that only headers changed. No claim is made about the precise offsets of differences or about bitwise compatibility of compiler intermediates.
* Each probe exports all 382 cold cache records and all 411 changed records. Only the candidate's authorized changed set excludes `hello.verdict.cache/judged`, leaving 410 eligible records. Both broken and repaired calls have relay activation markers for each reached theorem or verdict. The cold and control builds have none. The repaired cache matches all 411 changed records. The unseeded application control matches all 382 shared records, missing 29 warm entries. The broken result lacks 169 changed records, adds two and changes eight. It supplies no handoff. The reader checks transfer inventories and relay activation. Internal reads and computational savings require additional instrumentation. The cold application control shares the lower build context.
* I matched every derivative entry, input and product to the phase records. The candidate `source-01/roster/pilot.json` is `6be12f728fa529459d7e59f607baf52994521265b594dbad2dac104a441291a6`. The corresponding prior roster is `9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469`. The independently reconstructed per-phase changed-name sets equal `delta.json` (`96f902ef2be4b9cff92b644034e81b38986255862b91aee44f8798103a8b65f3`). The order-sensitive invocation and cache scopes agree, as do the operator's driver pins. The reader also pins digest-pair projections of the exact changes because a name list alone cannot identify the differing bytes.

No claim here upgrades the experimental trust boundary, establishes authorized cache semantics outside this probe, measures a graph-only speedup, or allows reusing a prior proof decision for a changed application. A separately authorized worker must independently bind its own source, immutable inputs, current proof and exact executable, and retain all failure controls.
