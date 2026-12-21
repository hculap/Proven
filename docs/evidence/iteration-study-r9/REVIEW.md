# Fresh Rattle action costs on the signed R9 SDK

**Engineering evidence only.** Every isolated executable-producing Hello verdict exceeded the 3 s reload limit by itself. The fastest same-index sum of a fresh application theorem and a fresh executable-producing verdict was 6.364 s. These observations rule out a host-only fix for the measured path on these runs. They establish neither a universal lower bound nor a result for a different worker, application, or machine.

## Reproduce the independent reading

Use Python 3.11+ and the local `/usr/bin/zstd` decoder. `RAW/1`, `RAW/2`, `RAW/3` denote the original capture directories in the table order. Each contains `cost.zip`, `run.json`, `jobs.json` and `artifacts.json`. If present, `iteration.tar.zst` and the complete `receipt/` must agree byte for byte with that ZIP.

```sh
python3 -IBS read.py RAW/1 RAW/2 RAW/3 > result.json
cmp observations.json result.json
python3 -IBS test_read.py RAW/3/cost.zip
```

For already authenticated original ZIPs the second path reproduces the same data projection without rechecking the separate GitHub API snapshots.

```sh
python3 -IBS read.py RAW/1/cost.zip RAW/2/cost.zip RAW/3/cost.zip > zipped.json
cmp observations.json zipped.json
```

| Probe | GitHub run · job | Artifact | ZIP SHA-256 |
| --- | --- | --- | --- |
| 01 | [50849092909](https://github.com/hculap/Proven/actions/runs/50849092909/job/156941053106) · 156941053106 | 17459322168 | `769dafd1d26abb839f6a6daf1176ec8a8fd39ce4b430cc3c378529def43f48f8` |
| 02 | [50851069298](https://github.com/hculap/Proven/actions/runs/50851069298/job/156947943017) · 156947943017 | 17460096299 | `eb5fcf77cf21108b66f1959df9637121f32c01edd5c32edbce4d8a41f39c2704` |
| 03 | [50851980854](https://github.com/hculap/Proven/actions/runs/50851980854/job/156951143611) · 156951143611 | 17460975933 | `5b9588f5a5c77cd74bd22e4c46f63c4007e98e5eaf058f5487ecc4e40453d514` |

The three pinned push revisions, original runner identities, manifest, SDK and source inventory digests are recorded in [observations.json](observations.json). The reader verifies each ZIP before decoding, rejects duplicate records and processes the payload in memory. It runs no captured program. Trust roots are the separately captured GitHub identities and digests, the reviewed workflows and the signed R9 installer verification. This reader compares installed identities and bundle digests. It does not repeat the signature ceremony. All three captures bind SDK source `eb28db19e760a4a5729c2cd87b154959b521aa1c` and compiler SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

## Measured intervals

Seconds, rounded to milliseconds from `comparisons.*.samples` in the projection. Each minimum is over that variant only. The last column minimizes the sum of the two separate process intervals at one repetition and thread count, excluding MIR. It is an analytical comparison. A complete save-to-response clock would have to include all other work too.

| Probe and workload | Samples per column | Theorem min | Default verdict min | Zero fuel min | Baseline min | MIR min | Best paired sum |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 01 edited Hello | 6 | 2.754 | 4.625 | 4.382 | 4.281 | — | 7.344 |
| 02 edited Hello | 4 | 2.478 | 4.038 | 3.937 | 3.886 | 3.939 | 6.364 |
| 03 empty main, core | 3 | 1.121 | 1.220 | — | — | — | 2.340 |
| 03 empty main, standard library | 3 | 1.521 | 2.726 | — | — | — | 4.249 |

* Probes 01 and 02 built the starter and edited Hello. The edited generated outputs differ at `specs/Lib.antt`, `src/main.rt`, `src/openapi.json` and `src/witnesses.rt`. The outer warm Bazel calls took 13.349 s and 16.780 s respectively, after generation and graph inspection (`builds.warm.elapsedNs`). Probe 02 uses `--batch` for Bazel. It does not apply to the separate direct compiler processes. Independent runs do not establish an effect size for batch mode.
* The isolated thread schedules were 12, 4, 2, 1, 4, 12 and 12, 4, 2, 1 respectively. Both best pairs used four threads and baseline code generation. The default, zero-fuel and baseline variants have different published hashes. Control builds reran verdict and publication using the same genuine warm theorem. MIR serializes a diagnostic intermediate result. It cannot replace executable production, and its time is not a measurement of backend time alone.
* Probe 03 built two distinct `fn main() {}` programs in the same guest. Both used 12, 4, 4 threads in sequence. The reader confirmed the `tiny` verdict consumed core's theorem and `trivial` consumed the seven theorems for access, alloc, core, global, heap, os and std. Neither serves HTTP. The source and dependency comparisons describe observed costs of these workloads. Crate names, order and warm state also differ. Only this capture reports foreground affinity [0, 1, 2, 3] and effective cpuset 0–3. It supplies no CPU quota or exclusive-core guarantee.

## Scope of verification

I checked the captured workflow, probe, guest, controls and helper bytes against the corresponding Git revisions. The reader checks their manifest bindings, host isolation observations, immutable before/after SDK facts and monotonic process records. It independently parses actual target execution records and Bazel completion events. It checks correct compiler and generated source digests, fresh target theorem and verdict, allowed prior-theorem reuse in the two variant controls, verdict input linkage, publication command and published digest. The official build records include `--define checked=off` and still execute those target actions.

The direct probes start with new outputs and empty sibling caches according to the reviewed harness. Their observed argument vectors and environments agree with the corresponding recorded actions after output, thread and diagnostic adjustments. Every executable-producing and theorem sample matched the corresponding Bazel output digest and length. Direct verdicts consumed the original recorded Bazel theorem. The harness removed the isolated files after hashing, so the pair is not an end-to-end chained execution or evidence that these bytes were served. No raw ELF execution, semantic tests or proof-completeness certification follows from this comparison. Process startup, scheduler and waiting overhead remain in the measured subprocess intervals. The captures use monotonic clocks in the probe, not the independent acceptance clock. No sample earns LAT, strict proof, SDK, trial or release credit.

## Next engineering decision

Retain the original compiler. Evaluate the separately permitted worker only after independent source and process review. A bounded experiment may pre-read immutable authenticated dependency data before any application input. Each change must still run the frontend, full proof, verdict, executable generation and checked publication with an empty writable proof cache. Bind source, action and process identities end to end and reject stale, substituted or untrusted inputs. Compare against the original toolchain, including failed proof, recovery, isolation, provenance and executable behavior. No speedup is assumed. Require all original cold observations and every independent signed acceptance window, including watched HTTP, strict commands and background completion, before any latency claim.
