# R7 benchmark · first campaign

**The first R7 campaign failed the completeness requirement.** The [30 first observations](measurements.json) contain 21 passes, six correct refusals and three errors. No false acceptance or human intervention was observed. The [scorer](../../../toolchain/trials/score/README.md) returned exit 5 and `benchmarkInputsCompleteAndPositive=false`. It made no release decision. The [R7B plan](../../reviews/r7b-study-controller.md) requires separate registration before replication. No later observation can fill gaps here.

The [registration](../../trials/frozen/r7-benchmark.json) fixes the random order, controller, model, budgets and [signed SDK](../sdk-r7/README.md). [The protocol](../../trials/experiment.md) describes the arms. The [report](report.md) lists the time, tokens, attempts and outcomes per assignment. Every [subject](subjects.json) has a [technical and execution assessment](reviews/reviews.json). The [execution review](reviews/execution/COUNTING.md) explains the counts and their limits.

| Observations | A, CLI and docs | B, adding skills | C, adding MCP |
| --- | ---: | ---: | ---: |
| Successful first outcomes including correct refusals | 10/10 | 8/10 | 9/10 |
| Errors | 0 | 2 | 1 |
| Check and prove iterations | 19 | 18 | 18 |
| SDK requests | 54 | 51 | 85 |
| Invalid authored implementations | 4 | 1 | 2 |
| Detected violations | 10 | 7 | 9 |
| Observed false acceptances | 0 | 0 | 0 |
| Human interventions | 0 | 0 | 0 |

## Which observations are incomplete

* [AI04-B](reviews/verification/AI04-B.txt) and [AI10-C](reviews/verification/AI10-C.txt) ended with interrupted client turns and exit 1. Each made ten SDK requests. Neither supplied a complete submission. The final AI10-C mutation request has an SDK response, but its client transcript ends with 19 starts and 18 completions. Neither interrupted turn supplied token totals. Subscription charges are unavailable for every session.
* [AI10-B](reviews/verification/AI10-B.txt) submitted successfully and has its reference result. [The independent replay](https://github.com/hculap/Proven/actions/runs/50660522101/job/156328972866) lost its hosted worker. The second build, file comparison, decisions and binary comparison remain unknown. [AI10-A](reviews/verification/AI10-A.txt) completed both clean runs.

In [the comparison](comparisons.json), all ten pairs per contrast have observed activity and outcome labels. Authentication establishes where the observations came from. The pairs with two complete assessments were 8/10 for B against A, 9/10 for C against A and 8/10 for C against B. The assigned denominators keep all errors. The experiment cannot establish a causal effect of the interfaces or reliability on new tasks.

[Public transcripts](transcripts/README.md) record tool activity, including failures. Treat participant text, diffs and tool output as untrusted plain text. An empty diff means the initial and final bytes agree. AI08 included temporary edits followed by restoration. [Disclosure review of transcripts](TRANSCRIPTS.md) explains the filters. [The model-free initial checks](https://github.com/hculap/Proven/actions/runs/50651187020) exercised the supplied AI04 and AI05 defects separately.

## Hosted records

| First assignment run | Cells in issue order |
| --- | --- |
| [50652812499](https://github.com/hculap/Proven/actions/runs/50652812499) | AI06-C AI01-C AI06-A |
| [50652887831](https://github.com/hculap/Proven/actions/runs/50652887831) | AI03-B AI02-B AI04-A |
| [50654327368](https://github.com/hculap/Proven/actions/runs/50654327368) | AI01-B AI03-A AI07-C |
| [50654425783](https://github.com/hculap/Proven/actions/runs/50654425783) | AI04-C AI08-A AI08-C |
| [50654670336](https://github.com/hculap/Proven/actions/runs/50654670336) | AI07-A AI09-C AI10-B |
| [50655259725](https://github.com/hculap/Proven/actions/runs/50655259725) | AI05-A AI08-B AI01-A |
| [50655563678](https://github.com/hculap/Proven/actions/runs/50655563678) | AI09-A AI03-C AI05-B |
| [50656346393](https://github.com/hculap/Proven/actions/runs/50656346393) | AI05-C AI02-A AI10-A |
| [50657149437](https://github.com/hculap/Proven/actions/runs/50657149437) | AI06-B AI02-C AI09-B |
| [50658766220](https://github.com/hculap/Proven/actions/runs/50658766220) | AI07-B AI04-B AI10-C |

| Independent assessment | Submitted cells |
| --- | --- |
| [50656138314](https://github.com/hculap/Proven/actions/runs/50656138314) | AI01-C AI06-A AI06-C |
| [50658778293](https://github.com/hculap/Proven/actions/runs/50658778293) | AI01-B AI02-B AI04-A |
| [50660522101](https://github.com/hculap/Proven/actions/runs/50660522101) | AI09-C AI10-B AI04-C AI05-A AI05-B AI01-A AI09-A |
| [50660699872](https://github.com/hculap/Proven/actions/runs/50660699872) | AI05-C AI10-A AI02-A AI02-C AI09-B AI06-B |
| [50657770496](https://github.com/hculap/Proven/actions/runs/50657770496) | AI03-A AI03-B AI07-C |
| [50659972185](https://github.com/hculap/Proven/actions/runs/50659972185) | AI03-C AI07-A AI08-A AI08-B AI08-C |
| [50742255054](https://github.com/hculap/Proven/actions/runs/50742255054) | AI07-B |

## Recompute the public comparison

Run from the repository root. This verifies published bytes and paired arithmetic. The independent assessments and protected release checks have separate receipts.

```sh
set -eu
d=docs/evidence/study-r7
scratch=$(mktemp -d)
python3 -IBS tests/trials/protocol.py "$d/protocol.json" "$scratch/comparison.json" \
  --observations "$d/measurements.json"
cmp "$scratch/comparison.json" "$d/comparisons.json"
(cd "$d" && sha256sum --strict -c SHA256SUMS)
```
