# R8 project and agent materials

[Signed job 156653163541](https://github.com/hculap/Proven/actions/runs/50764891098/job/156653163541) executed the Rust CLI and recorded the files from `proven new sample --json`. The [R8 extraction](starter.json) has SHA-256 `f13e9adba8908a8db0f9ec79224b754eaee793c29dbf11b45203ea25a005b1f4`. All 31 starter files and all 21 procedure files agree with the [demonstrated project](../ag03-50568272083/starter.json). The original [Codex](../ag03-50568272083/codex.json) and [Claude Code](../ag03-50568272083/claude.json) observations cover those same bytes. Each client discovered the procedures and used `proven-create-app`. The comparison added no billed inference. The [signed calibration](https://github.com/hculap/Proven/actions/runs/50770194740) initialized an isolated new project and checked it.

Use the authenticated primary build's `evidence/distribution` directory as `DIST`. The [reader](../../../tests/trials/demo.py) checks the source, skill copies and links. Keep the two observation files from this evidence checkout when running from the immutable product tag.

```bash
set -eu
d=docs/observations
scratch=$(mktemp -d)
python3 -IB tests/trials/demo.py --measurement "$DIST" \
  --lock-sha256 ac7a39f687dd21d69bcfcbe8402b7df48f82bb8df44c634e364eef2992347144 \
  --out "$scratch/sample" >"$scratch/starter.json"
cmp "$scratch/starter.json" "$d/ag03-50764891098/starter.json"
jq -es '
  (.[0].starter == .[1].starter) and
  (.[0].procedures == .[1].procedures) and
  (.[0].starter | length == 31) and
  (.[0].procedures | length == 21)
' "$d/ag03-50568272083/starter.json" "$scratch/starter.json"
```
