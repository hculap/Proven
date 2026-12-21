#!/bin/bash
# Execute only from the read-only, isolated operator checkout.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
check_inputs() {
  test "$(git -C upstream rev-parse HEAD)" = "$RATTLE_REV"
  test "$(git -C upstream rev-parse HEAD^{tree})" = "$RATTLE_TREE"
  git -C upstream diff --exit-code HEAD
  (cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
  (cd external && sha256sum --strict --quiet -c "$work/evidence/external.sha256")
  [[ ! -e external/user.bazelrc && ! -L external/user.bazelrc ]]
  sha256sum --strict -c evidence/bazel.sha256
  echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
  echo "$(jq -er .compilerSha256 evidence/compiler.lock.json)  upstream/rattle/build/rattle" | sha256sum --strict -c
}
[[ $# -eq 1 && $1 =~ ^(baseline|edited|repair)$ && $(<evidence/variant.txt) == "$1" ]]
exec > >(tee evidence/domain.log) 2>&1
check_inputs
sha256sum --strict -c evidence/inspect.sha256
trap 'sha256sum --strict -c evidence/inspect.sha256; check_inputs' EXIT
python3 -IBS "$repo/toolchain/iteration/domain_probe.py" "$1"
