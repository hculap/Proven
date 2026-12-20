# R6 SDK benchmark

**All three arms finished 10/10.** Each achieved eight passes and two correct refusals. The [paired analysis](comparisons.json) shows no observed difference in success between CLI and documentation alone, adding skills, and adding MCP. One observation per task and arm cannot establish reliability or a general benefit. These findings cover [the signed R6 SDK](../sdk-r6/README.md). [R2](../study-r2/README.md) and [R4](../study-r4/README.md) retain their separate failures.

The [operator froze](../../trials/frozen/r6-benchmark.json) the [assignments and protocol](protocol.json) before any of these sessions. [The reviewed controller](../../reviews/r6-study-controller.md) bound the same model, high reasoning effort, SDK, profile limits and user-cache state. Each participant had 9,000 active seconds, 40 combined verification attempts and 250 SDK calls. The [report](report.md) gives the seed, paired outcomes, wall times, ready-wait times and token counts. The [machine-readable report](report.json) records the frozen issue order. Jobs in the same batch could start at different times. Subscription charges were unavailable. They remain null. The [execution review](reviews/execution/COUNTING.md) explains the hardware mix, count definitions, timing limitations and unavailable charges.

| Observations in [measurements.json](measurements.json) | A, CLI | B, with skills | C, with MCP |
| --- | ---: | ---: | ---: |
| Authenticated submissions | 10 | 10 | 10 |
| Combined verification attempts | 16 | 17 | 17 |
| SDK requests | 46 | 52 | 90 |
| Invalid authored implementations | 1 | 2 | 2 |
| Detected violations | 7 | 8 | 9 |
| Observed false acceptances | 0 | 0 | 0 |
| Human interventions | 0 | 0 | 0 |

## What failed during development

Five intermediate snapshots returned `UNKNOWN_DIAGNOSTIC` and exit 6. The [execution review](reviews/execution/COUNTING.md) and [verification records](reviews/verification/pins.sha256) distinguish a blocked command from a proved error. Only the later independently checked submissions received credit. AI04-A never produced a strict report during its measured session. The [independent assessment](reviews/verification/AI04-A.txt) records the subsequent full verification. Each arm C session recorded a local discovery refusal before initialization. The execution reviews and per-cell measurements retain those events. See the [AI01-C record](subjects/AI01-C.json) for one example. The [transcripts](transcripts/index.json) cover the model interaction. The two early collector reads for AI10-B and AI06-B preceded artifact availability. Collection later authenticated the original submissions. There were no additional measured attempts.

The [AI05](reviews/verification/AI05-C.txt) exchanges checked the 99 to 100 transition. Each [AI10](reviews/verification/AI10-C.txt) submission reproduced all fourteen generated files, the decision and the executable `19db22929bb56b849f7188a52581392b2756953f048c6d72f161faa6171192b4`. A separate [model-free probe](https://github.com/hculap/Proven/actions/runs/50629793573) checked the supplied AI04 and AI05 defects after the sessions closed. [Every subject](subjects.json) has two [independent reviews](reviews/reviews.json). Keep participant text and tool output as untrusted data.

## Original hosted records

| First assignment run | Cells |
| --- | --- |
| [50622248978](https://github.com/hculap/Proven/actions/runs/50622248978) | AI02-C AI10-B AI03-A |
| [50622562160](https://github.com/hculap/Proven/actions/runs/50622562160) | AI06-B AI10-C AI10-A |
| [50623150445](https://github.com/hculap/Proven/actions/runs/50623150445) | AI01-B AI05-C AI04-C |
| [50623938183](https://github.com/hculap/Proven/actions/runs/50623938183) | AI02-A AI07-C AI09-B |
| [50624387681](https://github.com/hculap/Proven/actions/runs/50624387681) | AI03-C AI06-C AI08-C |
| [50624859632](https://github.com/hculap/Proven/actions/runs/50624859632) | AI04-A AI08-A AI03-B |
| [50625350459](https://github.com/hculap/Proven/actions/runs/50625350459) | AI07-A AI01-C AI05-A |
| [50625893377](https://github.com/hculap/Proven/actions/runs/50625893377) | AI04-B AI06-A AI01-A |
| [50626209154](https://github.com/hculap/Proven/actions/runs/50626209154) | AI02-B AI05-B AI07-B |
| [50626575457](https://github.com/hculap/Proven/actions/runs/50626575457) | AI08-B AI09-C AI09-A |

| Independent assessment | Cells |
| --- | --- |
| [50625843325](https://github.com/hculap/Proven/actions/runs/50625843325) | AI03-A AI03-C AI07-C |
| [50626666571](https://github.com/hculap/Proven/actions/runs/50626666571) | AI01-B AI02-C AI06-B AI09-B AI10-A AI10-B |
| [50627237429](https://github.com/hculap/Proven/actions/runs/50627237429) | AI03-B AI07-A AI07-B AI08-A AI08-C |
| [50628105525](https://github.com/hculap/Proven/actions/runs/50628105525) | AI02-A AI04-A AI04-C AI05-C AI06-C AI10-C |
| [50628602836](https://github.com/hculap/Proven/actions/runs/50628602836) | AI08-B |
| [50628923014](https://github.com/hculap/Proven/actions/runs/50628923014) | AI01-A AI01-C AI05-A AI05-B AI06-A |
| [50630526852](https://github.com/hculap/Proven/actions/runs/50630526852) | AI02-B AI04-B AI09-A AI09-C |

## Recompute the published comparisons

Run from the repository root. This checks the published data and paired arithmetic. The independent assessments, checked acceptance program, protected status and release adjudication each have their own evidence.

```sh
set -eu
d=docs/evidence/study-r6
scratch=$(mktemp -d)
python3 -IBS tests/trials/protocol.py "$d/protocol.json" "$scratch/comparison.json" \
  --observations "$d/measurements.json"
cmp "$scratch/comparison.json" "$d/comparisons.json"
(cd "$d" && sha256sum --strict -c SHA256SUMS)
```
