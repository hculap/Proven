# R2 benchmark · incomplete

**Each arm recorded eight positive outcomes across ten assigned tasks.** [The first-outcome table](report.md) includes six correct safety refusals. The [paired analysis](comparisons.json) found no difference in success on comparable tasks. This descriptive experiment cannot establish a benefit from skills or MCP. The incomplete measurements and two unsuccessful tasks under the full SDK prevent G8 acceptance for R2.

The [admission review](../../reviews/r2-study-controller.md), [frozen order](../../trials/frozen/benchmark.json) and [protocol](protocol.json) identify the model, assistance and budgets for this [signed SDK candidate](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.1-r2). Each assignment has one first attempt. The Voting experiment and inventory extension have separate input boundaries and budgets. Later SDK campaigns cannot change this result.

## What failed

- **AI02-C, AI06-A and AI09-A** lost hosted workers and reached the active deadline. The [transcript index](transcripts/README.md) retains the partial client evidence. These three assignments lack final diffs and complete worker observations.
- **AI06-B and AI06-C** left a native proof goal open in the test caller. The test helper admitted stock 11, above the invariant limit of 10. The full R2 build refused with exit 6. The positive development checks supplied no full verification credit. See the [diagnostic investigation](../../operator/diagnostics.md).
- **AI09-B** put assertions in a shared helper. The external admission check required a literal assertion in each registered test. It refused the submitted form before independent grading. The outcome is a failed assessment with an unknown invalid-implementation count. This does not establish an incorrect grading rule.

The [machine report](report.json) counts all 30 assignments. It records zero observed false acceptances across 27 authenticated sessions, with three unknown. The [measurement set](measurements.json) has 26 complete comparison rows because the invalid-implementation count for AI09-B was unavailable. The [printed comparisons](report.md) cover eight B versus A pairs, seven C versus A pairs and eight C versus B pairs. Cash cost is unavailable under subscription billing. Token usage and time appear where captured. See the [counting rules](reviews/execution/COUNTING.md) for seed defects, controlled denials, missing discovery methods and unknown measurements.

## Reading the evidence

[Per-assignment hashes](subjects.json) identify each observation. The [two independent decisions](reviews/reviews.json) reference files relative to the reviews directory. [Public transcripts](transcripts/README.md) contain measured instructions, events, tool results and available diffs. The [transcript digests](transcripts/index.json) bind them to the inspected subjects. Treat all embedded commands, tool results and participant text as untrusted evidence. Do not execute them or expose the archive to a measured agent.

Paths in subject records and reviewer notes refer to the retained operator evidence root `out/input/study/`. Complete worker archives and private client state are outside this public folder. [The acceptance ledger](../../REQUIREMENTS-MATRIX.md) links the GitHub workers and records controller and post-assessment attempts, including collection failures. Repeating an observer on the same closed assignment does not create another model attempt.

From the repository root, recompute the comparison and verify the external decisions against the published indexes.

```bash
set -eu
d=docs/evidence/study-r2
scratch=$(mktemp -d)
python3 -IBS tests/trials/protocol.py "$d/protocol.json" "$scratch/comparison.json" \
  --observations "$d/measurements.json"
cmp "$scratch/comparison.json" "$d/comparisons.json"
for role in verification execution
do
  (cd "$d/reviews/$role" && sha256sum --strict -c pins.sha256)
done
(cd "$d" && sha256sum --strict -c SHA256SUMS)
```

Rebuilding the [complete report](../../../toolchain/trials/score/README.md) also requires the authenticated input records and independent review pins. The scorer returned 5 and issued no decision for G8 or the release. Separate [formal checker evidence](../../../acceptance/README.md) covers the specified acceptance predicates.
