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
check_inputs
case "$1" in
  warm)
    "$repo/toolchain/host.sh" > evidence/guest.host
    python3 -IB "$repo/toolchain/m0/preflight.py" > evidence/permissions.json
    (cd external && sha256sum --strict -c "$work/evidence/external.sha256")
    python3 -IB "$repo/toolchain/image.py" &
    image=$!
    python3 -IB "$repo/toolchain/m0/warm.py" external upstream-cache \
      "$repo/toolchain/library.lock.json" evidence/upstream
    wait "$image"
    ;;
  outside)
    python3 -IB - "$repo" <<'PY'
from pathlib import Path
import sys
repo=Path(sys.argv[1])
sys.path.insert(0,str(repo))
from toolchain.m0.warm import check_inputs, read
from toolchain.build import build
from toolchain.m0.experiment import run_binary, success
item=read(repo/'toolchain/library.lock.json')
folder=Path.cwd()/'evidence/outside'
success(build(Path.cwd()/'external',folder,'//:program',item['compilerSha256']))
print(check_inputs(item,folder)['archivedSha256'])
run_binary(folder)
PY
    ;;
  inventory)
    python3 -IB "$repo/toolchain/m1/verify.py"
    ;;
  m3|samples|history|cli|mcp|sensitivity|ci)
    sha256sum --strict -c evidence/inspect.sha256
    python3 -IB "$repo/toolchain/$1/probe.py"
    sha256sum --strict -c evidence/inspect.sha256
    ;;
  m2)
    sha256sum --strict -c evidence/inspect.sha256
    python3 -IB "$repo/toolchain/m2/probe.py"
    sha256sum --strict -c evidence/inspect.sha256
    ;;
  acceptance)
    python3 -IB "$repo/toolchain/cycle/acceptance.py"
    ;;
  link)
    python3 -IB "$repo/toolchain/cycle/link/observe.py"
    ;;
  dev)
    (cd external && bash "$repo/toolchain/dev-rattle-pack.sh" "$work/program.dev.tar.gz") | tee evidence/pack.log
    sha256sum program.dev.tar.gz > evidence/dev.sha256
    ;;
  *) exit 2 ;;
esac
check_inputs
