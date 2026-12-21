#!/bin/bash
# Called via toolchain/guest.sh in the trusted iteration-domain matrix.
set +x
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../../..")
work=$PWD
[[ $repo == /home/runner/work/Proven/Proven && $work == "$repo/out/build" && $EUID != 0 ]]
[[ $# == 1 && $1 =~ ^(baseline|edited|repair)$ && $(<evidence/variant.txt) == "$1" ]]
[[ ! -e evidence/rejection.log && ! -L evidence/rejection.log ]]
source "$repo/toolchain/pins.env"

check_inputs() {
  [[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
  test "$(git -C upstream rev-parse HEAD)" = "$RATTLE_REV"
  test "$(git -C upstream rev-parse HEAD^{tree})" = "$RATTLE_TREE"
  git -C upstream diff --exit-code HEAD
  (cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
  (cd external && sha256sum --strict --quiet -c "$work/evidence/external.sha256")
  [[ ! -e external/user.bazelrc && ! -L external/user.bazelrc ]]
  sha256sum --strict -c evidence/bazel.sha256
  echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
  echo "$(jq -er .compilerSha256 evidence/compiler.lock.json)  upstream/rattle/build/rattle" | sha256sum --strict -c
  sha256sum --strict -c evidence/inspect.sha256
}

exec > >(tee evidence/rejection.log) 2>&1
check_inputs
trap check_inputs EXIT
driver="$repo/toolchain/iteration/rejection/drive.py"
python3 -IBS "$driver" guard "$1"
/bin/bash --noprofile --norc "$repo/toolchain/iteration/domain-work.sh" "$1"
check_inputs
python3 -IBS "$driver" collect "$1"
