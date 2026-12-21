# Additional SDK checker controls at R9

The signed archive identified by the [R9 descriptor](../../sdk-r9/descriptor.json) ran in three new guests in [50829653815](https://github.com/hculap/Proven/actions/runs/50829653815). Each lane has its own authenticated receipt and guest observation. See the [independent review](REVIEW.md) and [input and effect pins](pins.json) for the raw journal comparison, including the limits on cancellation and caller attribution.

| Entry | Job | Cases | Direct records |
| --- | --- | ---: | --- |
| Watcher | 156873271523 | 14 | [Receipt](dev.json) · [audit](dev-audit.json) |
| Strict proof and build | 156873270862 | 22 | [Receipt](strict.json) · [audit](strict-audit.json) |
| Background queue, worker and display | 156873271463 | 56 | [Receipt](background.json) · [audit](background-audit.json) |

The independent count was 161 requests, 145 results consumed, 16 lost results and 14 mount refusals before any request. Four losses occurred after a worker had queued. Those submissions returned success for queueing. Each subsequent status reported `FAILED` and exit 6. The prior published result remained usable. Fresh workers completed after restoration. These cases supplement [the CLI, MCP and CI controls](../README.md). They grant no release credit.

## Reacquire from the repository root

Use a private working filesystem with space for the retained checkouts and guest observations. Set `TMPDIR` there first. This procedure needs Git, Python, the GitHub CLI with read access to public Actions artifacts, and the dependencies in the [controller instructions](../../../../toolchain/developer/faults/README.md). Run before the original workflow artifacts expire. It never executes a downloaded SDK or guest payload.

~~~bash
set -euo pipefail
umask 077
proof=$PWD/docs/evidence/controls-r9/developer
D=$(mktemp -d)
SOURCE=2e50791d26dc1e698856b4d02d8ebf4393ca6dcd
CONTROL=038121120d3f6a19e4457e99401ed8ef2fa885b7
git clone --quiet --no-checkout https://github.com/hculap/Proven.git "$D/review"
cd "$D/review"
git switch --quiet --detach "$SOURCE"
test -z "$(git status --porcelain --untracked-files=all)"
git cat-file -e "$CONTROL^{commit}"
test "$(git diff --name-status "$SOURCE" "$CONTROL")" = "$(printf 'A\ttoolchain/developer/faults/request.json')"
for pair in dev:156873271523 strict:156873270862 background:156873271463
do
  lane=${pair%:*}
  python3 -IBS toolchain/developer/faults/observe.py \
    --source "$SOURCE" --control "$CONTROL" --run 50829653815 \
    --job "${pair#*:}" --lane "$lane" \
    --workflow-sha256 ce942c7d75e20c3075bb5461232378506cff804cf5e3dff3e99dd34eb7777fd0 \
    --request-sha256 d849203b2560a97ca907205af6dc40b49578d70531a34e412be3289fe0990228 \
    --sdk-sha256 6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3 \
    --out "$D/$lane"
  cmp "$proof/$lane-audit.json" "$D/$lane/checked/developer/evidence/audit/stdout"
  python3 -IBS - "$proof/$lane.json" "$D/$lane/authenticated.json" <<'PY'
import json, sys
from pathlib import Path
observed=[]
for file in sys.argv[1:]:
    record=json.loads(Path(file).read_bytes())
    # API snapshots include fresh metadata. The collector verifies both of them.
    metadata=record.pop("metadataSha256")
    if not metadata or record["failures"] or record["jobConclusion"] != "success":
        raise ValueError(file)
    observed.append(json.dumps(record, sort_keys=True))
if observed[0] != observed[1]:
    raise ValueError("different authenticated job or evidence")
PY
done
printf 'Retained observations in %s\n' "$D"
~~~

The second independent acquisition of these three jobs by the operator reproduced the three receipt digests and all guest audit bytes. The command block, including its final newline, has SHA-256 `4ff5afeca5314e97a74ca8d4e18e0e5709e26600208bbe6db17a7b0acfa4c499`. Snapshot times and local paths may vary. Each acquisition checks the live metadata before the comparison.
