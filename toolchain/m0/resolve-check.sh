#!/bin/bash
# Check the locked resolution in an offline process, without invoking Rattle.
set -euo pipefail
work=$PWD
repo=$(cd "$(dirname "$0")/../.." && pwd)
python3 -IB "$repo/toolchain/m0/preflight.py" > evidence/permissions.json
cat evidence/permissions.json
cd external
sha256sum -c "$work/evidence/external.sha256"
bazel --nosystem_rc --nohome_rc --batch aquery --define checked=off --lockfile_mode=error \
  --include_commandline --include_param_files --output=jsonproto 'deps(//:program)' \
  > "$work/evidence/external-actions.json" 2> "$work/evidence/analysis.log" || {
    cat "$work/evidence/analysis.log" >&2
    exit 6
  }
sha256sum -c "$work/evidence/external.sha256"
git -C "$work/upstream" diff --exit-code HEAD
