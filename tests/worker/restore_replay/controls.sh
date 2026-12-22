#!/bin/bash
# Test-only fixtures. This command never invokes a campaign, guest, staging or grant issuer.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
ulimit -S -t 180 -v 2600000 -f 600000 -n 128 -c 0
[[ $# == 3 ]]
reader=$(dirname "$(realpath -e -- "$0")")
cold=$(dirname "$reader")/cold_replay
objects=$1
helper=$2
scratch=$3
for item in "$cold" "$objects" "$objects/objects" "$objects/HEAD" \
            "$helper" "$helper/restore.py" "$helper/proposal.json" "$(dirname -- "$scratch")"; do
    [[ "$item" == "$(realpath -e -- "$item")" ]]
done
for item in "$reader/__pycache__" "$cold/__pycache__" "$scratch"; do
    [[ ! -e "$item" && ! -L "$item" ]]
done
[[ "$scratch" == "$(realpath -m -- "$scratch")" ]]
mkdir -m 700 -- "$scratch"
isolated=(
    /usr/bin/timeout --kill-after=5 240 /usr/bin/nice -n 15
    /usr/bin/bwrap --unshare-all --new-session --die-with-parent --clearenv
    --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
    --dev /dev --tmpfs /tmp --chdir /tmp --dir /checks
    --ro-bind "$reader" /checks/restore_replay --ro-bind "$cold" /checks/cold_replay
)
"${isolated[@]}" --dir /git --dir /git/refs --ro-bind "$objects/HEAD" /git/HEAD \
    --ro-bind "$objects/objects" /git/objects --bind "$scratch" /stage \
    /usr/bin/python3 -IBS -c '
import sys
from pathlib import Path
sys.path.insert(0, "/checks/restore_replay")
from test_compare import REVISION, TREE
import origin
origin.materialize(Path("/stage/operator"), REVISION, TREE)
'
"${isolated[@]}" --ro-bind "$scratch/operator" /operator --dir /helper \
    --ro-bind "$helper/restore.py" /helper/restore.py --ro-bind "$helper/proposal.json" /helper/proposal.json \
    /usr/bin/python3 -IBS /checks/restore_replay/test_compare.py -v
