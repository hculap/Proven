# R7 project and agent materials

[Signed job 156283497559](https://github.com/hculap/Proven/actions/runs/50648173839/job/156283497559) executed the Rust CLI and recorded the files from `proven new sample --json`. The [R7 extraction](starter.json) has SHA-256 `06c527db568e2749081340a06cff23ff76036520dc770b0be2e0a62f241d865e`. All 31 starter files and all 21 procedure files agree with the [demonstrated project](../ag03-50568272083/starter.json). The original [Codex](../ag03-50568272083/codex.json) and [Claude Code](../ag03-50568272083/claude.json) observations cover those same bytes. Each client discovered the procedures and used `proven-create-app`. The comparison added no billed inference. The [new Voting workspace](../../evidence/voting-r7/REVIEW.md) independently exercised the R7 starter.

Use the authenticated primary build's `evidence/distribution` directory as `DIST`. The [reader](../../../tests/trials/demo.py) checks the source, skill copies and links. Keep the two observation files from this evidence checkout when running from the immutable product tag.

```bash
set -eu
d=docs/observations
scratch=$(mktemp -d)
python3 -IB tests/trials/demo.py --measurement "$DIST" \
  --lock-sha256 ccf5637ec8c3eb7af2b0d5ea4f11e900dc00221ade1b614eca77627ad9b6eb1d \
  --out "$scratch/sample" >"$scratch/starter.json"
cmp "$scratch/starter.json" "$d/ag03-50648173839/starter.json"
jq -es '
  (.[0].starter == .[1].starter) and
  (.[0].procedures == .[1].procedures) and
  (.[0].starter | length == 31) and
  (.[0].procedures | length == 21)
' "$d/ag03-50568272083/starter.json" "$scratch/starter.json"
```
