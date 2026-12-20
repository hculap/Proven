# R6 project and client evidence

The [R6 publication](https://github.com/hculap/Proven/actions/runs/50616100686)
at `64916fd78fb5caae1594e6f947affdd383a748bf` includes the [observed starter](starter.json).
The primary build called `proven new sample --json`. Its result digest
is recorded as `executed`. The distribution includes the project under
both template and example paths.

The [earlier installed sample](../ag03-50568272083/starter.json) was the
input for the actual [Codex](../ag03-50568272083/codex.json) and
[Claude Code](../ag03-50568272083/claude.json) demonstrations. Both clients
discovered the five procedures and used `proven-create-app`. Their
original observations stay linked to that sample. No additional inference
was needed to compare the R6 starter. The following replay checks all
31 project files including the 21 instruction files against the measured
digests. The material reader checks each project-relative Markdown link,
approved external reference and installed skill copy.

Use the authenticated primary build's `evidence/distribution` directory
as `DIST` in the pinned source checkout.

```bash
set -eu
d=docs/observations
scratch=$(mktemp -d)
python3 -IB tests/trials/demo.py --measurement "$DIST" \
  --lock-sha256 a3deb0f5d49b21ad365ae5ef7943814781475f0f89331003822603b9b5c86695 \
  --out "$scratch/sample" >"$scratch/starter.json"
cmp "$scratch/starter.json" "$d/ag03-50616100686/starter.json"
jq -e -s '
  (.[0].starter == .[1].starter) and
  (.[0].procedures == .[1].procedures) and
  (.[0].starter | length == 31) and
  (.[0].procedures | length == 21)
' "$d/ag03-50568272083/starter.json" "$scratch/starter.json"
```

The replay uses the same product and materials as the signed source.
The two observation directories were added after that source was tagged.
Supply the observation directories from this evidence checkout if verifying
against the tag.
