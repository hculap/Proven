#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
[[ $# == 1 && $1 == /* && $1 == "$(realpath -e -- "$1")" && -f "$1/findings.json" && -f "$1/host.json" ]]
snapshot=$(mktemp -d)
trap 'rm -r -- "$snapshot"' EXIT
git archive afc7290ab81d7adea6729aa025470ca03ac28946 -- toolchain/iteration/{hostcost,probe,witness}.py tests/sdk/probes.py toolchain/cli/hello-control.json | tar -C "$snapshot" -xf -
ulimit -t 90
ulimit -v 1600000
cpu=$(python3 -IBS -c 'import os; print(min(os.sched_getaffinity(0)))')
nice -n 16 taskset -c "$cpu" bwrap --die-with-parent --unshare-all --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --proc /proc --dev /dev \
 --ro-bind /etc/ld.so.cache /etc/ld.so.cache --tmpfs /tmp --tmpfs /work --tmpfs /sdk \
 --ro-bind "$snapshot/toolchain/iteration/hostcost.py" /tools/hostcost.py \
 --ro-bind "$snapshot/tests/sdk/probes.py" /tools/probes.py \
 --ro-bind "$snapshot/toolchain/iteration/witness.py" /tools/witness.py \
 --ro-bind "$snapshot/toolchain/iteration/probe.py" /tools/probe.py \
 --ro-bind "$snapshot/toolchain/cli/hello-control.json" /edit.json \
 --ro-bind "$here/review.py" /tools/review.py \
 --ro-bind "$1" /result \
 --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv TZ UTC --setenv PATH /usr/bin:/bin \
 --chdir /tmp /usr/bin/python3 -IBS /tools/review.py
