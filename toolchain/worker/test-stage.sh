#!/bin/bash
# Stage the actual observer imports before the expensive native build.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
source "$here/stage.sh"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
for n in 05 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 27; do
    trial=$scratch/$n
    mkdir -p "$trial/operator/tools"
    echo "phase-$n" >"$trial/experiment.txt"
    worker_observer_files "$here/../iteration" "$trial" "$trial"
    python3 -IBS - "$n" "$trial/operator/tools" <<'PY'
import os
import sys
n, tools = sys.argv[1:]
sys.path.insert(0, tools)
import records
if n != "05":
    import workerpipes
if n == "05":
    import hotbridge
if n in "08 09 11 12 15 17 19 20 21 22 23 24".split():
    import decoder
    import hotbridge
    assert decoder.Decoder and os.path.samefile(hotbridge.__file__, tools + "/hotbridge.py")
PY
done
