# R9 generality evidence

The [independent review](REVIEW.md) traces U01–U04 and their concrete uses. [Source, action and invocation identities](pins.json) cover Inventory, Hello, Echo, the additional route fixtures and isolated faults. The [profile supplement](limits.md) distinguishes the recorded ARM parser checks from the hosted native program runs. Author-defined validators in this interface are declarative. The implementation uses each project's ranges, shapes and captures.

An overall G7 decision also requires the separate Voting experiment, project delivery and clean replay. G7 binding review must include that new application and consideration of every applicable extension. See the [experiment protocol](../../trials/experiment.md) and [implementation ledger](../../REQUIREMENTS-MATRIX.md#expanded-demonstration--sdk-and-g7).

## Recheck the parser observation

[Captured result](limits-result.json), [every original logged file as UTF-8](limits-files.json), [controller tests](limits-tests.txt). In a checkout containing the immutable R9 source object, reconstruct the recorded files and run the original five checks. The revision selector is the only change to the historical harness. The reader runs from the reviewed source. The archived inspector output remains data.

~~~bash
set -euo pipefail
umask 077
D=$(mktemp -d)
P=docs/evidence/generality-r9
S=eb28db19e760a4a5729c2cd87b154959b521aa1c
echo "5d314d3c8b530e1b89847da2b1a09bbc6bced8089f547838b54eb1b4118cd501  $P/limits-result.json" | sha256sum --strict -c -
echo "b1926681c90b7f21d67c62dc4fa623eb8ff2dced45e9adf0bd9ec3f62c02a046  $P/limits-files.json" | sha256sum --strict -c -
git show "$S:toolchain/general-limits/run.py" |
  sed "s/^REVISION = \"b74b54673819aca898c15fd008427fe68ecacf2f\"$/REVISION = \"$S\"/" >"$D/run.py"
git show "$S:toolchain/general-limits/test_capture.py" >"$D/test_capture.py"
echo "e4c973b0d0ddafcd21c41a94073c7a6bf0eadbde7d8b076cf09c55e4fc8ce807  $D/run.py" | sha256sum --strict -c -
echo "c9ebf47976a4843bb73bb2a4a39b9be08e35acc1bf8e7d32c6c42c47f820cc3b  $D/test_capture.py" | sha256sum --strict -c -
python3 -IBS - "$D" "$P" <<'PY'
import hashlib, json, sys
from pathlib import Path
w,p = map(Path, sys.argv[1:])
root = w / "g7-limits-r9-1"
root.mkdir()
raw = (p / "limits-result.json").read_bytes()
(root / "result.json").write_bytes(raw)
index = json.loads(raw)["logs"]
files = json.loads((p / "limits-files.json").read_bytes())
if {k:hashlib.sha256(v.encode()).hexdigest() for k,v in files.items()} != index:
    raise ValueError("unexpected file content or name")
for name, data in files.items():
    file = root / name
    if file.resolve() != file or not file.is_relative_to(root):
        raise ValueError(name)
    file.parent.mkdir(parents=True, exist_ok=True)
    with file.open("xb") as output:
        output.write(data.encode())
PY
python3 -IBS "$D/test_capture.py" "$D/g7-limits-r9-1" 5d314d3c8b530e1b89847da2b1a09bbc6bced8089f547838b54eb1b4118cd501
~~~

The checks include a wrong span, a different failing case and a changed expectation. The controller removed its temporary inspector and target at exit. Use the [new-build instructions](limits.md#reproduction) to exercise a fresh inspector. The output path, timing and inspector digest may vary. Compare the selected source and the actual diagnostics independently.
