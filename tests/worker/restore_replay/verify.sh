#!/bin/bash
# Host-only comparison. Input selectors and operator files must already be independently reviewed.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
ulimit -S -t 480 -v 2600000 -f 600000 -n 128 -c 0
[[ $# == 8 && $2 =~ ^[0-9a-f]{64}$ ]]
reader=$(dirname "$(realpath -e -- "$0")")
cold=$(dirname "$reader")/cold_replay
pins=$1
expected=$2
records=$3
cold_pins=$4
cold_records=$5
objects=$6
helper=$7
scratch=$8
for item in "$pins" "$records" "$records/worker-restore.zip" "$records/worker-restoration-kit.zip" \
            "$cold" "$cold_pins" "$cold_records" "$objects" "$objects/objects" "$objects/HEAD" \
            "$helper" "$helper/restore.py" "$helper/proposal.json" "$(dirname -- "$scratch")"; do
    [[ "$item" == "$(realpath -e -- "$item")" ]]
done
for item in "$reader/__pycache__" "$cold/__pycache__" "$scratch"; do
    [[ ! -e "$item" && ! -L "$item" ]]
done
[[ "$scratch" == "$(realpath -m -- "$scratch")" ]]
mkdir -m 700 -- "$scratch" "$scratch/staging" "$scratch/replay"
isolated=(
    /usr/bin/timeout --kill-after=5 600 /usr/bin/nice -n 15
    /usr/bin/bwrap --unshare-all --new-session --die-with-parent --clearenv
    --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
    --dev /dev --tmpfs /tmp --chdir /tmp --dir /checks
    --ro-bind "$reader" /checks/restore_replay --ro-bind "$cold" /checks/cold_replay
    --ro-bind "$pins" /pins.json --ro-bind "$cold_pins" /cold.json --ro-bind "$records" /records
)
prior=$("${isolated[@]}" --dir /git --dir /git/refs --ro-bind "$objects/HEAD" /git/HEAD \
    --ro-bind "$objects/objects" /git/objects --bind "$scratch/staging" /stage \
    /usr/bin/python3 -IBS /checks/restore_replay/campaign.py "$expected")
[[ "$prior" =~ ^[0-9a-f]{64}$ ]]
/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 /bin/bash --noprofile --norc "$cold/verify.sh" \
    "$cold_pins" "$prior" "$cold_records" "$objects" "$helper" "$scratch/cold"
"${isolated[@]}" --ro-bind "$scratch/staging/operator" /operator --dir /helper \
    --ro-bind "$helper/restore.py" /helper/restore.py --ro-bind "$helper/proposal.json" /helper/proposal.json \
    --ro-bind "$cold_records" /cold-records --ro-bind "$scratch/cold/replay" /prior \
    --dir /archives --ro-bind "$records/worker-restoration-kit.zip" /archives/worker-kit.zip \
    --ro-bind "$records/worker-restore.zip" /archives/worker-commission.zip \
    --bind "$scratch/replay" /replay /usr/bin/python3 -IBS /checks/restore_replay/compare.py "$expected"
