# R8 proof sensitivity

[Run 50761926537](https://github.com/hculap/Proven/actions/runs/50761926537) used `7dde37421827058d57ae24aa291c838d573a4dab`. The [measurement](measurement.json), [observations](observations.json) and [summary](summary.json) identify every result. The [independent review](../intent-r8/SENSITIVITY.md) reconciles the program actions and rejection layers. Both unchanged programs verified. All 14 changes were rejected as expected, including the missing shared proof edge at type checking. Strict mutation acceptance requires its own balance counterexample and executable controls.

## Recheck

Start from an operator checkout containing this evidence and the measured revision.

```bash
set -euo pipefail
umask 077
proof=$PWD/docs/evidence/sensitivity-r8
d=$(mktemp -d)
src=7dde37421827058d57ae24aa291c838d573a4dab
git worktree add --quiet --detach "$d/source" "$src"
cd "$d/source"
python3 -IB toolchain/cycle/measurement.py sensitivity 50761926537 "$src" "$d/input" >"$d/receipt.json"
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
