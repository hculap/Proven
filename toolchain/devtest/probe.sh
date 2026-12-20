#!/bin/bash
# Host-only experiment in the prepared network-isolated disposable guest.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && $EUID != 0 && $CARGO_NET_OFFLINE == true ]]
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
check_inputs() {
  test "$(git -C upstream rev-parse HEAD)" = "$RATTLE_REV"
  test "$(git -C upstream rev-parse HEAD^{tree})" = "$RATTLE_TREE"
  git -C upstream diff --exit-code HEAD
  (cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
  sha256sum --strict -c evidence/bazel.sha256
  sha256sum --strict -c evidence/inspect.sha256
  echo "$(jq -er .compilerSha256 evidence/compiler.lock.json)  upstream/rattle/build/rattle" | sha256sum --strict -c
}
check_inputs
result=0
python3 -IB "$repo/toolchain/devtest/probe.py" || result=$?
check_inputs
exit "$result"
