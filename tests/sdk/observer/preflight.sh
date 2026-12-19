#!/bin/bash
# Run only on an isolated GitHub-hosted Linux runner against reviewed fixtures.
set -euo pipefail

if [[ $EUID != 0 ]]; then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $# == 1 ]] || {
        echo 'A fresh hosted x86-64 runner and one new output directory are required.' >&2
        exit 6
    }
    here=$(realpath "$(dirname "$0")")
    mkdir -m 700 "$1"
    output=$(realpath "$1")
    mkdir -m 700 "$output/result"
    scratch=$(mktemp -d "$RUNNER_TEMP/proven-observer.XXXXXXXX")
    for tool in collect launch; do
        env -i PATH=/usr/bin:/bin /usr/bin/cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror \
            "$here/$tool.c" -o "$scratch/$tool"
    done
    uname -srm > "$output/kernel.txt"
    (cd "$here"; sha256sum collect.c launch.c preflight.sh decode.py stimulus.py inspect_exec.py) > "$output/source.sha256"
    (cd "$scratch"; sha256sum collect launch) > "$output/build.sha256"
    # No controller credentials enter the guest namespace.
    sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash "$here/preflight.sh" --inside "$(id -u)" "$(id -g)" "$here" "$scratch" "$output" \
        2>&1 | tee "$output/collector.log"
    env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB "$here/inspect_exec.py" \
        --preflight --decoded "$output/events.jsonl" "$output" "$output/result/session.json" "$output/result/images.json" \
        | tee "$output/observation.json"
    exit 0
fi

[[ $$ == 1 && $# == 6 && $1 == --inside ]]
uid=$2 gid=$3 here=$4 scratch=$5 output=$6
[[ $uid != 0 && $gid != 0 && $output == /* ]]
image=/mnt
mount -t tmpfs -o size=48m,nosuid,nodev tmpfs "$image"
mkdir -p "$image"/{usr/bin,usr/lib,dev,tmp,proc,tools,result,etc}
chmod 1777 "$image/tmp"
for dir in /usr/lib/x86_64-linux-gnu /usr/lib/python3.12 /usr/lib64 /proc; do
    mkdir -p "$image$dir"
    mount --bind "$dir" "$image$dir"
    mount -o remount,bind,ro,nosuid "$image$dir"
done
for dir in bin lib lib64; do ln -s "usr/$dir" "$image/$dir"; done
for file in /dev/null /dev/urandom; do
    touch "$image$file"
    mount --bind "$file" "$image$file"
done
cp /etc/ld.so.cache "$image/etc/"
cp /usr/bin/python3.12 "$image/usr/bin/"
cp /usr/bin/python3.12 "$image/tools/renamed"
cp "$scratch/launch" "$here/stimulus.py" "$here/decode.py" "$image/tools/"
printf '#!/usr/bin/python3.12\npass\n' > "$image/tools/helper"
chmod 755 "$image/tools/"{helper,launch,renamed} "$image/usr/bin/python3.12"
mount --bind "$output/result" "$image/result"
exec "$scratch/collect" "$image" "$uid" "$gid" "$output" /usr/bin/python3.12 -IBS /tools/stimulus.py
