# R7 linked proof controls

[Run 50646451856](https://github.com/hculap/Proven/actions/runs/50646451856) evaluated the complete native targets at `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. [The archive measurement](measurement.json) identifies the worker. [The summary](summary.json) lists 16 results with their original file hashes. [The observation index](observations.json) also pins the action invocations, input digests, diagnostics and successful ELF digests.

Both [unchanged Inventory](inventory/unchanged.json) and [unchanged Echo](echo/unchanged.json) verified. All 14 changes were rejected at the expected checks. PASS on a negative fixture means that the reader confirmed its specified failure. In particular the [missing shared proof edge](inventory/shared.json) is a type error. The [branch change](inventory/branch.json) reaches the reserve decision clause, and the [induction case](inventory/induction.json) fails the initialization proof. These controls do not replace the required strict mutation command or give credit for its exact-stock witness.

## Reproduce the read

Use a fresh operator checkout containing the pinned source with authenticated GitHub artifact access. From a checkout containing this evidence directory, run the following.

```bash
set -euo pipefail
umask 077
proof=$PWD/docs/evidence/sensitivity-r7
d=$(mktemp -d)
src=7401ad6ebaa7fc51324fbec66a004ba59309ebcb
git worktree add --quiet --detach "$d/source" "$src"
cd "$d/source"
python3 -IB toolchain/cycle/measurement.py sensitivity 50646451856 "$src" "$d/input" >"$d/receipt.json"
cmp "$d/receipt.json" "$proof/measurement.json"
python3 -IB toolchain/sensitivity/recheck.py "$d/input/review" "$d/receipt.json" >"$d/replay.json"
cmp "$d/replay.json" "$proof/observations.json"
python3 -IB toolchain/sensitivity/test_diagnostics.py -v --archive "$d/input/original/sensitivity.tar.zst"
f="$d/input/review/evidence/sensitivity"
cmp "$f/summary.json" "$proof/summary.json"
jq -er '.expected[]' "$proof/summary.json" | while read -r name
do
  cmp "$f/$name/result.json" "$proof/$name.json"
done
```
