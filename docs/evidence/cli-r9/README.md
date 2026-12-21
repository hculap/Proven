# CLI and diagnostic checks for R9

[Run 50800249727](https://github.com/hculap/Proven/actions/runs/50800249727)
worker 156772253041, attempt 1, source `eb28db19e760a4a5729c2cd87b154959b521aa1c`.
The [standalone receipt](50800249727.review.json) names the CLI archive.
The [independent review](REVIEW.md) and [findings](facts.json) cover T12,
the diagnostic cases, the separate test-only failure and the supporting
MCP, installation and contradictory-rule observations. Check the
[four file hashes](SHA256SUMS) before using these observations.

All 68 transcripts matched. Of 139 diagnostic entries, 115 have a
resolvable evidence link. For the other 24, the retained command streams
document usage, declaration, preflight or policy decisions and combined
priority cases. See the [limitations](REVIEW.md). These do not imply
additional verifier launches. The receipt's reuse summary is separate
from the actual production and theorem actions. Full qualification and
the extension each need their own identities and decisions.

## Reacquisition and refusal check

Run in a clean trusted evidence checkout. Allocate scratch on a volume
with space for the raw and expanded CLI archive. Until artifact expiry the
acquirer can fetch the original run. With an already authenticated archive,
set `CAPTURE` to its directory and start at `POLICY` with a fresh `D`.

```bash
set -euo pipefail
umask 077
D=$(mktemp -d)
CAPTURE="$D/cli"
python3 -IB toolchain/cycle/measurement.py cli 50800249727 \
  eb28db19e760a4a5729c2cd87b154959b521aa1c "$CAPTURE" >"$D/receipt.json"
echo "c57699cc64b45d07055bb18438ab76bf72408ab53344fdf51e4ae9f739d97aa6  $D/receipt.json" | sha256sum --strict -c -
POLICY="$CAPTURE/review/evidence/cli/private/outside/p-e784fde80dedf0b83461fd8e40426a44/T11/policy.tar.zst"
RECORDS="$D/retained"
INDEX_SHA256=ce302f2a5b903f1a9f63acff1f67b92582c683ae22ee514adfcbb572639c246c
mkdir "$RECORDS"
python3 -IBS - "$POLICY" "$RECORDS" "$INDEX_SHA256" <<'PY'
import sys,json,hashlib,tarfile,subprocess
from pathlib import Path
src=Path(sys.argv[1]).parents[1]/'T12'
dst=Path(sys.argv[2])
wanted={'pilots/json/final/bundle/reviews/inventory.json'}
wanted.update(f'frozen/{name}.tar.zst.files.json' for name in
              ['conflict-report','conflict-test','json-open','json-survived','json-timeout'])
ix='workflows.tar.zst.files.json'
raw=(src/ix).read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[3]
(dst/ix).write_bytes(raw)
index=json.loads(raw)
seen=set()
with subprocess.Popen(['/usr/bin/zstd','-dc',src/'workflows.tar.zst'],stdout=subprocess.PIPE) as stream:
    with tarfile.open(fileobj=stream.stdout,mode='r|') as tape:
        for item in tape:
            if item.name not in wanted:continue
            assert item.isfile() and item.size < 64*1024*1024 and item.name not in seen
            data=tape.extractfile(item).read()
            assert hashlib.sha256(data).hexdigest()==index[item.name]
            out=dst/item.name
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(data)
            seen.add(item.name)
    while stream.stdout.read(1024*1024):pass
    assert stream.wait()==0 and seen==wanted
PY
set -euo pipefail
REVISION=eb28db19e760a4a5729c2cd87b154959b521aa1c
POLICY_SHA256=5dd99c37f00f54e2d0589443627f09d0730633b52711b3dc603230d55df3684a
INDEX_SHA256=ce302f2a5b903f1a9f63acff1f67b92582c683ae22ee514adfcbb572639c246c
python3 -IBS tests/refusal_audit/standalone.py --self-test
python3 -IBS tests/refusal_audit/standalone.py --role cli "$POLICY" "$RECORDS" \
  --revision "$REVISION" --policy-sha256 "$POLICY_SHA256" --index-sha256 "$INDEX_SHA256" >"$D/refusals.json"
cmp "$D/refusals.json" docs/evidence/cli-r9/standalone-cli9.json
```

The index binds the files to the standalone policy. The direct role
selects `reviews/inventory.json` and cannot stand in for the protected
`reviews/inventory-ci.json`. The [matched replay](standalone-cli9.json)
contains 51 reports in refusal directories and four in-run rejections.
Of the 55 cases, 50 failed preflight with exit 3. Five passed preflight.
Among those five, `conflict-report` then exited 3 at `report --strict`,
which wrote the additional refusal directory. The other four were
`conflict-test`, `open`, `survived` and `timeout`.

## Independent negative test

[Additional artifact 17447040461](https://github.com/hculap/Proven/actions/runs/50800249727/artifacts/17447040461)
has ZIP digest `f61a9a261d62d7d7f03d2165e788b624f259e2a4a35c26ed81fe1a0a419f8f16`
and inner `validation.tar.zst` digest
`a9d4ba857e006e7b37fbe686d96387e3ba828730aa851081122af12f158443c4`.
The negative test places a stock of 1,000,001 in a test-only caller.
Both the development and full checks returned exit 4. In the strict
run only the test theorem failed. The published application sibling
could not grant the failing run a successful verdict.

```bash
gh api repos/hculap/Proven/actions/artifacts/17447040461/zip >"$D/validation.zip"
echo "f61a9a261d62d7d7f03d2165e788b624f259e2a4a35c26ed81fe1a0a419f8f16  $D/validation.zip" | sha256sum --strict -c -
unzip -p "$D/validation.zip" validation.tar.zst >"$D/validation.tar.zst"
echo "a9d4ba857e006e7b37fbe686d96387e3ba828730aa851081122af12f158443c4  $D/validation.tar.zst" | sha256sum --strict -c -
tar --zstd -xOf "$D/validation.tar.zst" validation-pilot/observation.json
```
