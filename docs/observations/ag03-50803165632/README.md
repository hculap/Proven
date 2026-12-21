# R9 project and agent materials

The [independent review](AG03.md) and its [measurement pins](ag03.json) retain the original sources and limits.

[Build](https://github.com/hculap/Proven/actions/runs/50803165632/job/156782358528) and [repeat](https://github.com/hculap/Proven/actions/runs/50803165632/job/156782358553) each ran `proven new sample --json` on the signed candidate source. The [first extraction](build.json) and [second extraction](repeat.json) agree with each other and the [original project](../ag03-50568272083/starter.json) at every one of the 31 project paths and 21 procedure paths. Their `executed` hashes differ because each covers that job's own request, invocation ID and elapsed time. All remaining fields in the two underlying creation records are identical.

The [Codex](../ag03-50568272083/codex.json) and [Claude Code](../ag03-50568272083/claude.json) captures document discovery and use of these exact procedure files. The comparison uses those historical client observations. No additional inference was charged for R9.

Recheck in the evidence checkout with `BUILD` and `REPEAT` set to the respective authenticated `evidence/distribution` directories.

```bash
set -eu
d=docs/observations
dest=$(mktemp -d)
for lane in build repeat
do
  src=$BUILD
  if test "$lane" = repeat; then src=$REPEAT; fi
  python3 -IB tests/trials/demo.py --measurement "$src" \
    --lock-sha256 9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc \
    --out "$dest/$lane" >"$dest/$lane.json"
  cmp "$dest/$lane.json" "$d/ag03-50803165632/$lane.json"
  jq -es '
    (.[0].starter == .[1].starter) and
    (.[0].procedures == .[1].procedures) and
    (.[0].starter | length == 31) and
    (.[0].procedures | length == 21)
  ' "$d/ag03-50568272083/starter.json" "$dest/$lane.json"
done
jq -es 'map(del(.invocationId, .elapsedMs, .data.request)) | .[0] == .[1]' \
  "$BUILD/create-starter.json" "$REPEAT/create-starter.json"
```

## Check the worked example on the two signed installations

Use the independently authenticated [SDK observations](../../evidence/sdk-r9/REVIEW.md)
from jobs 156794409479 and 156794409539 in that order. Set each variable
to the corresponding absolute `evidence/exercise/result/capture`
directory. The following comparison reads inert records only.

```bash
export FIRST SECOND
bash tests/trials/procedure_observations.sh
```

The [comparison](../../../tests/trials/procedure_observations.sh) and
its independent replay both passed. The two jobs created the same
31-file starter, ran the plain dev and build commands, served HTTP 200
on loopback port 8080 with the exact Hello message, and published ELF
`a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`.
The strict proof IDs were `p-a7a9e20b82b4f81ce6f352ea36c55fed` and
`p-90d8ff65b1b53e8899dd41c9fc924b28`. Each job used its own ID for
test, mutation and strict reporting.

Both historical clients discovered the five skills and used
`proven-create-app`. That observation concerns the identical
procedures on their original sample. We did not charge another client
call or count either sample as a measured agent session. The installation
exercises used the explicit test run ID and `openapi --json`.
[Standalone CLI observations](../../evidence/cli-r9/REVIEW.md) separately
cover the OpenAPI check. These records establish the worked example.
They do not establish that a client independently invoked every skill
or ran each recipe verbatim.
