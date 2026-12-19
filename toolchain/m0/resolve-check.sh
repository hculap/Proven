#!/bin/bash
# Check the locked resolution in an offline process, without invoking Rattle.
set -euo pipefail
work=$PWD
repo=$(cd "$(dirname "$0")/../.." && pwd)
(cd upstream && sha256sum --strict -c "$repo/toolchain/premises.sha256") > evidence/premises.log
cp "$repo/toolchain/premises.sha256" evidence/
python3 -IB "$repo/toolchain/m0/preflight.py" > evidence/permissions.json
cat evidence/permissions.json
cd external
sha256sum -c "$work/evidence/external.sha256"
cp -R "$repo"/toolchain/m0/{numeric,tcp} .
for probe in external:program numeric:proof_probe tcp:tcp_probe; do
  pkg=${probe%:*}
  target=//${probe}
  if [[ $pkg == external ]]; then target=//:program; fi
  bazel --nosystem_rc --nohome_rc --batch aquery --define checked=off --lockfile_mode=error \
    --include_commandline --include_param_files --output=jsonproto "deps($target)" \
    > "$work/evidence/$pkg-actions.json" 2> "$work/evidence/$pkg-analysis.log" || {
      cat "$work/evidence/$pkg-analysis.log" >&2
      exit 6
    }
done
# Exercise the exact logging format on upstream's library hash actions alone.
# This deliberately collects no Rattle verdict and cannot satisfy M0a or M0c.
bazel --nosystem_rc --nohome_rc --batch build --define checked=off --lockfile_mode=error \
  --output_groups=hashes --execution_log_json_file="$work/evidence/hash-spawns.jsonl" \
  --build_event_json_file="$work/evidence/hash-events.jsonl" @rattle//bazel:linux_logic
test -s "$work/evidence/hash-spawns.jsonl"
python3 -IB "$repo/toolchain/m0/plan_check.py" "$work/evidence" | tee "$work/evidence/plan-check.log"
sha256sum -c "$work/evidence/external.sha256"
git -C "$work/upstream" diff --exit-code HEAD
