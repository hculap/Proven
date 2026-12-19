#!/bin/bash
# From the disposable work directory after fetch.sh, in a clean network namespace.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/pins.env"
work=$PWD
evidence=$work/evidence
mode=${1:-full}
case "$mode" in full|first|resume|finish) ;; *) exit 2 ;; esac
exec > >(tee "$evidence/$mode.log") 2>&1
trap 'rc=$?; echo "$rc" > "$evidence/$mode.exit"; date -u --iso-8601=seconds; df -B1 .; exit "$rc"' EXIT
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
ip -brief address
ss -lntup
"$here/host.sh" > "$evidence/$mode.host"
cd upstream
test "$(git rev-parse HEAD)" = "$RATTLE_REV"
test "$(git rev-parse HEAD^{tree})" = "$RATTLE_TREE"
git diff --exit-code HEAD
sha256sum --check --strict "$here/upstream.sha256"
cd rattle
test ! -e build/rattle
export JOBS=4 JOB_MEMORY=3
date -u --iso-8601=seconds
# The staged route uses only whole sections of the hash-checked script. Rerun
# stage 0 in each VM, comparing its generated sources and AnTT before resuming.
run_steps() {
  local part=$1
  shift
  /usr/bin/time -v -o "$evidence/$part.time" "$@"
}
if [[ $mode == full ]]; then
  run_steps bootstrap ./bootstrap.sh
else
  run_steps prepare bash -c "$(head -n 34 bootstrap.sh)" ./bootstrap.sh
  sha256sum build/cargo/release/antt build/compiler/*/*/src/lib.rt \
      build/compiler/backend/abi/tables/listings/src/lib.rt > "$evidence/generated.sha256"
  if [[ $mode != first ]]; then
    cmp "$work/incoming/generated.sha256" "$evidence/generated.sha256"
  fi
  if [[ $mode == finish ]]; then
    install -m755 "$work/incoming/bootstrap" build/stage1/bootstrap
    run_steps self-host bash -c "$(sed -n '17,21p;28p;44,62p' bootstrap.sh)" ./bootstrap.sh
  else
    if [[ $mode == resume ]]; then
      tar --zstd -xf "$work/incoming/work.tar.zst"
    fi
    # Stage 0's WORK is designed to resume from completed, atomically renamed
    # terms. Recheck all proofs with the fresh per-run AnTT cache after a pause.
    status=0
    run_steps reference timeout -k 90s 295m bash -c "$(sed -n '17,21p;28p;36,42p' bootstrap.sh)" ./bootstrap.sh || status=$?
    mkdir "$work/handoff"
    cp "$evidence/generated.sha256" "$work/handoff/"
    if [[ $status == 124 && $mode == first ]]; then
      test -d build/stage1/bootstrap.work
      tar --zstd -cf "$work/handoff/work.tar.zst" build/stage1/bootstrap.work
    elif (( status )); then
      exit "$status"
    else
      cp build/stage1/bootstrap "$work/handoff/"
      sha256sum build/stage1/bootstrap | tee "$evidence/stage1.sha256"
    fi
    git diff --exit-code HEAD
    exit 0
  fi
fi
git diff --exit-code HEAD
cmp build/stage4/rattle build/stage5/rattle
cmp build/stage5/rattle build/rattle
file build/rattle
sha256sum build/stage{4,5}/rattle build/rattle | tee "$evidence/compiler.sha256"
cp build/cargo/antt/Cargo.lock "$evidence/antt.Cargo.lock"
cp build/cargo/image/Cargo.lock "$evidence/image.Cargo.lock"
