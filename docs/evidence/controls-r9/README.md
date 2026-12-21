# R9 acceptance checker integration

[AIV01–AIV06](formal.md) and the [independent technical review](independent.md) give the proof boundaries. The [prepared application measurements](prepared.json), [installed SDK checks](installed.md) and [external status configuration](external.json) address different integration surfaces. None of these observations can issue a release decision.

## CLI and MCP

[The original run](https://github.com/hculap/Proven/actions/runs/50800249825) at `eb28db19e760a4a5729c2cd87b154959b521aa1c` failed. The [incident record](incident/README.md) preserves the unsuccessful attempt to withhold a result. The failed guest completed before [the fresh group](https://github.com/hculap/Proven/actions/runs/50815967676/job/156825988629) began. Some other groups were still running. The workers used two distinct Ubuntu guest inventories. The [independent review](prepared-review.md#disclosure-and-limits) records the differences. No common guest-image claim follows from the matching CLI and checker. The original matrix audit exited 1 with SHA-256 `e1c6fc8644a6056a06e15d11cdab0b0f4f042378f98d9b1b2d27517c74bd5115`.

The selection keeps the eleven successful groups and uses the complete second `modern-late` group from `23b8982c5bd066aec6ce44019e2a988bd6d8b13e`. Its one scheduler edit chose that group. The product identity over all 274 covered files remained `b90cc52c046c3e66b072a05872a74b13501cac3f2595f541b7ad245d36fe543a`. Its capture SHA-256 is `d8fcfdb31e9113baf7aacc7534c336650a02ee1c9737114fc2fa5add1a7013f6`. All 32 calls in this group came from the same observation. No individual failed call was replaced or counted as a semantic rejection.

The [pinned selection](prepared.json) has SHA-256 `c86319b728cd4824f4b82571075df116bc7b17df014953b98a2fe5603e26fe98`. The audit consumed index `08384420760ea787da8b35b822eae4980a295a04b289accae1917dbe47b03cc1` and emitted `b80652a1598324c3dc802c06e56511279fc705cd49dc376ab93065a09ebd9da1` with `MATCH` and no conflicts or differences. The [independent inspection](prepared-review.md) and [input joins](prepared-review.json) cover both outcomes.

| Calls across 40 subjects | Count |
| --- | ---: |
| Prerequisites | 150 |
| Positive controls | 77 |
| Missing checker | 31 |
| Substituted checker | 31 |
| Withheld checker result | 79 |

The 368 command calls made 970 checker requests. Of those, 891 had a consumed response. Withheld results blocked 47 authorizations, 20 proof steps, one strict decision and 11 displays. Calls and requests have different denominators. These figures come from the group counters in the selection and the independent join.

### Reacquire

Use an authenticated GitHub reader outside the guest with a trusted checkout containing [the selector](../../../tests/decision/reacquire.py) from `6623c8052fdf0f1a947bcb252dc5a8f9b33cbefb`. The two measured Git revisions must be present. The fetch step downloads and verifies original artifacts. Verification and the three reader controls run offline.

~~~bash
set -euo pipefail
umask 077
scratch=$(mktemp -d)
python3 -IBS tests/decision/reacquire.py --release r9 fetch "$scratch/selection"
python3 -IBS tests/decision/reacquire.py --release r9 verify "$scratch/selection" >"$scratch/replay.json"
python3 -IBS tests/decision/reacquire_checks.py --release r9 "$scratch/selection" "$scratch/replay.json" -v
sha256sum "$scratch/selection/index.json" "$scratch/replay.json"
~~~

The second acquisition yielded index `6976a43e00076a2203ec2d81a405171e02fc8ca260e794882e84e036a9ca8720` and replay `0bb1b2f60f2ef3f72765124f7b214a32416fa9fea8e643438e8a8d207f7708e7`. All three methods passed. The retained operator log digest is `c658dd77e8d891944e19d63908cadfdf8512698bbab6960d97d391710d5f62b1`. Acquisition timestamps, local paths and the resulting index digests can vary. The reader checks the underlying artifact identities and content separately and fails on changed captures, controls or release assignments.

[Developer entry points](developer/README.md) include a separate signed SDK and checker exercise for automatic reload, strict proof and build, background calls and worker failure after queueing. The [independent observations](developer/REVIEW.md) identify all losses and refusals.
