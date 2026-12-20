# Protected native baseline at 33b8dca

[Run 50617985259](https://github.com/hculap/Proven/actions/runs/50617985259) accepted the four-route Inventory application at `33b8dca9e389ad17a91be17f26c852e53cca5742` on its first attempt. Its separate controller was `349e3aceb0abf14749099f38f77d153151a41a85`. [The required status](prerequisites/check.json) and [external rules](rules.json) were retrieved and authenticated while this check was current. This is a PR qualification. It cannot confer release status.

| Measured identity | Value |
| --- | --- |
| [Qualification](prerequisites/qualification.json) | `p-f821fa47b66391ab9a17d9cfc5f31b7a` |
| [Source and B16 prerequisites](prerequisites/subject.json) | `b3f0587c5461445e05e9f99e74bd7ca75d0cc6402dc84bc4d706d1a0876352ab` |
| [Reacquisition](measurement.json) | `815eb815369f20d954f302eb5b4b6156d639fc58d3ef3aa1dc64c0d1923cdc0c` |
| Checked, published and executed ELF | `b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3` |
| Report | `26321cc58af23be6b79c670a97043790e04146fe6b04b0b9037eb7f827b4c7b1` |
| Checked member ledger | `8b56910391a7d60b484eb918821be1c6b32a4e426717b4d8358e405ec4a7d2cb` |

## Reacquire

Use the full history including `ci/proven-acceptance` and an authenticated GitHub reader. Run the operator from the repository root. Supply the verified R6 SDK descriptor at `SDK_DESCRIPTOR` with SHA-256 `bec7a14dc8d19f7fe4cfa6bf828f09645b772df2ceab6edbb9848cd0c34ebdeb`. The live check lookup deliberately refuses an obsolete status. [Archive metadata](measurement.json) identifies the original ZIP, artifact ID, compressed evidence and checked file ledger independently of the current status.

```sh
set -eu
d=$(mktemp -d)
controller=349e3aceb0abf14749099f38f77d153151a41a85
python3 -IB toolchain/cycle/measurement.py qualification 50617985259 "$controller" "$d/worker" >"$d/measurement.json"
cmp "$d/measurement.json" docs/evidence/qualification-r6b/measurement.json
echo "bec7a14dc8d19f7fe4cfa6bf828f09645b772df2ceab6edbb9848cd0c34ebdeb  $SDK_DESCRIPTOR" | sha256sum -c -
python3 -IB toolchain/ci/qualification.py --directory "$d/worker/review" --measurement "$d/measurement.json" \
  --sdk "$SDK_DESCRIPTOR" --controller "$controller" --out "$d/qualified"
diff -r docs/evidence/qualification-r6b/prerequisites "$d/qualified/prerequisites"
p="$d/worker/review/evidence/cli/work/project/out/p-f821fa47b66391ab9a17d9cfc5f31b7a"
sha256sum "$p/report.json" "$p/bin/inventory"
jq '.checks.tests[] | [.id,.status]' "$p/report.json"
jq '.checks.mutations[] | [.id,.status,.goal,.witness,.reason]' "$p/report.json"
jq '.verified | map_values(.verification | [.exit, (.cases|length)])' "$p/outside/T11/summary.json"
```

All 5,627 files matched the original checksums. T01–T12 passed. The linked report contains eleven successful build actions, typing and safety proved, and zero project axioms. The warm upstream bootstrap's 51 reused actions in `measurement.json` are separate from those application actions. T11 matched 55 negative cases across exits 3, 4, 5 and 6. The T12 reader accepted all 68 records with zero missing cases and zero mismatches. The earlier [50614553733](https://github.com/hculap/Proven/actions/runs/50614553733) failed `json-timeout` and both verification stages. That capture matched 54 of 55 T11 records and remains a failure. The [calibration change](../../reviews/timeout-calibration.md) is a separate test-harness revision.

T10 killed only the semantic edit on `returns-then-id-eq1-clause-balance` after typing succeeded. Its V03 witness starts with (10, 4), requests three units of item one and should finish at (7, 4). The mutant preserved ten and would require 13 = 10. The unchanged copy passed. The parser classified M-SYNTAX invalid. The independent call reader and protected validator rejected M-BIND and M-GUARD respectively. M-DEADLINE was a tool error. No control received semantic kill credit.

See also the [CLI, MCP and CI controls](../controls-r6/README.md) and [typed implications](../controls-r6/formal.md). All HTTP observations remain tests.
