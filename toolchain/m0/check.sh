#!/bin/bash
# Enter via the guest with PWD set to the disposable work directory.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
phase=$1
sha=$2
id=$3
shift 3
[[ "$sha" =~ ^[0-9a-f]{64}$ && "$id" =~ ^[a-zA-Z0-9][-a-zA-Z0-9_.]{0,80}$ ]]
[[ $(cat evidence/run-id) == "$id" ]]
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
check_inputs() {
  test ! -e upstream/rattle/user.bazelrc && test ! -L upstream/rattle/user.bazelrc
  test ! -e external/user.bazelrc && test ! -L external/user.bazelrc
  test "$(git -C upstream rev-parse HEAD)" = "$RATTLE_REV"
  test "$(git -C upstream rev-parse HEAD^{tree})" = "$RATTLE_TREE"
  git -C upstream diff --exit-code HEAD
  (cd upstream && sha256sum -c --strict "$repo/toolchain/upstream.sha256")
  (cd "$repo" && sha256sum -c --quiet --strict "$OLDPWD/evidence/proven.sha256")
  echo "$sha  upstream/rattle/build/rattle" | sha256sum -c --strict
  sha256sum --quiet --strict -c evidence/bazel.sha256
  echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
  python3 -IB "$repo/toolchain/m0/inputs.py"
}
if [[ "$phase" == preflight ]]; then
  python3 -IB "$repo/toolchain/image.py"
  "$repo/toolchain/host.sh" > evidence/guest.host
  "$repo/toolchain/m0/resolve-check.sh"
  "$repo/toolchain/validator.sh" "$PWD" install
  check_inputs
  exit
fi
check_inputs
if [[ "$phase" == recheck ]]; then
  python3 -IB - "$repo" "$id" "$sha" "$1" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from toolchain.m0.receipt import verify
verify(Path.cwd(),*sys.argv[2:])
PY
  exit
fi
ss -lntup > "evidence/$phase.before"
status=0
python3 -IB "$repo/toolchain/m0/experiment.py" "$phase" "$sha" --run-id "$id" "$@" || status=$?
ss -lntup > "evidence/$phase.after"
check_inputs
exit "$status"
