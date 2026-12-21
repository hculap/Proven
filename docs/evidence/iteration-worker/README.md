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

[Earlier phase 4](https://github.com/hculap/Proven/actions/runs/50863707737) stopped on `Rattle-alloc-crate-typing`. Phase 4b retained global typing in the final check. The [separate phase 7 review](REVIEW.md) with [independent evidence](audit.json) found a plausible cause in process-global claim accumulation. The affected archives contained hashes only for those files. No claim about the precise differing bytes is justified from them. The next studies reset the request-local log only at a quiescent boundary in the disposable projection and retain both products on a mismatch. A matching result still requires a separate trust review before deployment.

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
