#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
[[ $# == 1 && -d $1 && $(realpath -e "$1") == "$1" && -f $1/findings.json ]]
snapshot=$(mktemp -d)
trap 'rm -r -- "$snapshot"' EXIT
git archive 42ba6a91c29c7e36f6f5215218915d5bc023246e -- toolchain/iteration/{hostcost,probe,graph_wire}.py tests/sdk/probes.py | tar -C "$snapshot" -xf -
ulimit -t 90
ulimit -v 1100000
cpu=$(python3 -IBS -c 'import os; print(min(os.sched_getaffinity(0)))')
nice -n 16 taskset -c "$cpu" bwrap --die-with-parent --unshare-all --new-session --clearenv --cap-drop ALL \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --proc /proc --dev /dev \
    --ro-bind /etc/ld.so.cache /etc/ld.so.cache --tmpfs /tmp \
    --ro-bind "$snapshot/toolchain/iteration" /tools \
    --ro-bind "$snapshot/tests/sdk/probes.py" /base/probes.py \
    --ro-bind "$here/review.py" /review.py --ro-bind "$1" /result \
    --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv TZ UTC --setenv PATH /usr/bin:/bin \
    --chdir /tmp /usr/bin/python3 -IBS /review.py
