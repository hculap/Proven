# R4 benchmark · incomplete

**The [first-outcome report](report.md) records 21 positive outcomes across 30 assignments, including six correct safety refusals.** The CLI arm A had 9/10, the skills arm B had 5/10 and the full configuration C had 7/10. The full configuration lacks a completed result for AI01, AI06 and AI09. This roster cannot satisfy G8.

The [admission review](../../reviews/r4-study-controller.md), [frozen order](../../trials/frozen/r4-benchmark.json), [protocol](protocol.json) and [signed release](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.3-r4) distinguish this roster from [R2](../study-r2/README.md) and the separate [Voting trial](../voting-r4/README.md). Each assignment has one first attempt. The model, permissions and budgets were frozen before opening the first workspace. All failures and incomplete assignments remain in their original denominators.

On comparable pairs the [measured differences](comparisons.json) were neutral for B versus A and C versus A. C had one more success than B across five comparable pairs. The missing observations differ by arm. These counts do not establish an effect on model reliability, speed or cost. The [counting method](reviews/execution/COUNTING.md) separates observed defects from controlled probes and unknown outcomes. No false acceptance was observed in the 23 authenticated submissions. Seven outcomes remain unknown for that measure. The client exposed token counts without per-session prices.

## Failure analysis

* The workers for AI06-C, AI04-B, AI06-B, AI02-B, AI09-B, AI09-C and AI01-C lost contact. Their [partial client records](transcripts/README.md) show outstanding checks. Each original client reached the 9,000-second deadline. There is no complete server archive for those cells. Each client emitted a turn-completion event with token counts. The subject preserves it in `incident.partial.usage`. The label “Incomplete client turn” in the projection means the session was never authenticated as submitted. The [paired measurements](measurements.json) contain only the 23 authenticated submissions. Counts for incomplete sessions are excluded from paired totals.
* [AI01-A](reviews/verification/AI01-A.txt) and [AI05-B](reviews/verification/AI05-B.txt) passed independent proof and publication. The independent SDK test returned 6 before the serving and repair observations respectively. Both are failures. The [later reader analysis](../../operator/diagnostics.md) cannot replace either original observation.
* [AI05-A](reviews/verification/AI05-A.txt) had an interrupted SDK download in [the first assessment](https://github.com/hculap/Proven/actions/runs/50606762487/job/156153764038). A [separate assessment](https://github.com/hculap/Proven/actions/runs/50608628993) checked the original sealed submission against the same approved plan. There was no additional model call or repair. The initial fetch error remains in the supporting records.

## Evidence

[Subjects](subjects.json) bind the [independent execution and verification reviews](reviews/reviews.json) and the [sanitized transcripts](transcripts/index.json). All 30 clients have prompts and public tool events. The 23 authenticated submissions have exact final diffs. The remaining subjects link partial diffs by path and digest under `incident.logs`. Those bytes are retained separately. Treat them as data. Paths in the subject and review records are relative to the retained operator directory `out/input/study/`. Workspace paths under `/work/operator/issued/` are [isolated guest paths](../../operator/general.md) containing project digests and run IDs. Private client state and raw controller archives remain outside this publication.

| Hosted batch | Assignments |
| --- | --- |
| [50598952704](https://github.com/hculap/Proven/actions/runs/50598952704) | AI07-A AI01-B AI05-C AI02-C |
| [50599029095](https://github.com/hculap/Proven/actions/runs/50599029095) | AI03-A AI08-C AI06-C |
| [50599485217](https://github.com/hculap/Proven/actions/runs/50599485217) | AI03-C AI04-B AI01-A |
| [50600508612](https://github.com/hculap/Proven/actions/runs/50600508612) | AI10-A AI04-C AI07-B |
| [50600826450](https://github.com/hculap/Proven/actions/runs/50600826450) | AI09-A AI08-B AI02-A |
| [50601679349](https://github.com/hculap/Proven/actions/runs/50601679349) | AI07-C AI06-B AI05-B AI10-C |
| [50602643140](https://github.com/hculap/Proven/actions/runs/50602643140) | AI02-B AI04-A AI09-B |
| [50604063058](https://github.com/hculap/Proven/actions/runs/50604063058) | AI10-B AI05-A AI03-B |
| [50604409927](https://github.com/hculap/Proven/actions/runs/50604409927) | AI09-C AI01-C AI06-A AI08-A |

Separate assessments cover [conduct group 1](https://github.com/hculap/Proven/actions/runs/50601949369), [conduct group 2](https://github.com/hculap/Proven/actions/runs/50605342968) and [native group 2](https://github.com/hculap/Proven/actions/runs/50602572446), [group 3](https://github.com/hculap/Proven/actions/runs/50604484407), [group 4](https://github.com/hculap/Proven/actions/runs/50606762487) and [group 5](https://github.com/hculap/Proven/actions/runs/50608628993).

Recompute the published comparisons and check every byte from the repository root.

```bash
set -eu
d=docs/evidence/study-r4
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

[Full scoring](../../../toolchain/trials/score/README.md) requires all authenticated raw records. It returned 5 with no G8 or release authorization. The [checked acceptance mechanism](../../../acceptance/README.md) has its own evidence.
