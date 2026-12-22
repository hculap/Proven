#!/bin/bash
# Separate test-only source, resource and original refusal controls. No campaign or staging.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
ulimit -S -t 180 -v 2600000 -f 600000 -n 128 -c 0
[[ $# == 4 ]]
reader=$(dirname "$(realpath -e -- "$0")")
records=$1
objects=$2
helper=$3
scratch=$4
for item in "$records" "$objects" "$objects/objects" "$objects/HEAD" \
            "$helper" "$helper/restore.py" "$helper/proposal.json" "$(dirname -- "$scratch")"; do
    [[ "$item" == "$(realpath -e -- "$item")" ]]
done
[[ ! -e "$reader/__pycache__" && ! -L "$reader/__pycache__" ]]
[[ "$scratch" == "$(realpath -m -- "$scratch")" && ! -e "$scratch" && ! -L "$scratch" ]]
mkdir -m 700 -- "$scratch" "$scratch/staging" "$scratch/test"
isolated=(
    /usr/bin/timeout --kill-after=5 240 /usr/bin/nice -n 15
    /usr/bin/bwrap --unshare-all --new-session --die-with-parent --clearenv
    --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
    --dev /dev --tmpfs /tmp --chdir /tmp --ro-bind "$reader" /reader
)
"${isolated[@]}" --dir /git --dir /git/refs --ro-bind "$objects/HEAD" /git/HEAD \
    --ro-bind "$objects/objects" /git/objects --bind "$scratch/staging" /stage \
    /usr/bin/python3 -IBS -c '
import sys
from pathlib import Path
sys.path.insert(0, "/reader")
from test_replay import CASE
import bound
import origin
origin.materialize(Path("/stage/operator"), CASE["revision"], CASE["sourcesSha256"])
tracked = origin.materialize(Path("/stage/current"), bound.REVISION, bound.SOURCES)
print("Pinned cold tree and tracked files", bound.SOURCES, len(tracked))
'
"${isolated[@]}" --ro-bind "$scratch/staging/current" /operator --dir /helper \
    --ro-bind "$helper/restore.py" /helper/restore.py --ro-bind "$helper/proposal.json" /helper/proposal.json \
    --dir /test /usr/bin/python3 -IBS /reader/test_replay.py Current -v
"${isolated[@]}" --ro-bind "$scratch/staging/operator" /operator --dir /helper \
    --ro-bind "$helper/restore.py" /helper/restore.py --ro-bind "$helper/proposal.json" /helper/proposal.json \
    --ro-bind "$records" /records --bind "$scratch/test" /test /usr/bin/python3 -IBS /reader/test_replay.py Controls -v
