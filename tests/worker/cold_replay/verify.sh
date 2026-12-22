#!/bin/bash
# Host-only. The caller supplies the campaign digest out of band.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
ulimit -S -t 480 -v 2600000 -f 600000 -n 128 -c 0
[[ $# == 6 && $2 =~ ^[0-9a-f]{64}$ ]]
reader=$(dirname "$(realpath -e -- "$0")")
pins=$1
expected=$2
records=$3
objects=$4
helper=$5
scratch=$6
for item in "$pins" "$records" "$objects" "$objects/objects" "$objects/HEAD" \
            "$helper" "$helper/restore.py" "$helper/proposal.json" "$(dirname -- "$scratch")"; do
    [[ "$item" == "$(realpath -e -- "$item")" ]]
done
[[ ! -e "$reader/__pycache__" && ! -L "$reader/__pycache__" ]]
[[ "$scratch" == "$(realpath -m -- "$scratch")" && ! -e "$scratch" && ! -L "$scratch" ]]
mkdir -m 700 -- "$scratch" "$scratch/staging" "$scratch/replay"
isolated=(
    /usr/bin/timeout --kill-after=5 600 /usr/bin/nice -n 15
    /usr/bin/bwrap --unshare-all --new-session --die-with-parent --clearenv
    --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
    --dev /dev --tmpfs /tmp --chdir /tmp
    --ro-bind "$reader" /reader --ro-bind "$pins" /pins.json --ro-bind "$records" /records
)
"${isolated[@]}" --dir /git --dir /git/refs --ro-bind "$objects/HEAD" /git/HEAD \
    --ro-bind "$objects/objects" /git/objects --bind "$scratch/staging" /stage \
    /usr/bin/python3 -IBS /reader/origin.py "$expected"
"${isolated[@]}" --ro-bind "$scratch/staging/operator" /operator --dir /helper \
    --ro-bind "$helper/restore.py" /helper/restore.py --ro-bind "$helper/proposal.json" /helper/proposal.json \
    --bind "$scratch/replay" /replay /usr/bin/python3 -IBS /reader/replay.py "$expected"
