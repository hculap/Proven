#!/bin/bash
# Keep only the guest's closed journal, controls, measurements and the sample.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(dirname "$(realpath "$0")")
cd out
[[ $PWD == "$(realpath .)" && ! -L developer && -d developer/evidence ]]
[[ ! -e developer.tar.zst && ! -e developer.sha256 ]]
sweep=0
python3 -IBS "$here/retired.py" || sweep=$?
{
    find -P developer/evidence -type f -print0
    if [[ -d developer/state/guest/my-api ]]; then
        find -P developer/state/guest/my-api -type f -print0
    fi
} | sort -zu > developer.members
xargs -0 -r sha256sum -- <developer.members >developer.sha256
printf 'developer.sha256\0' >>developer.members
tar --hard-dereference --zstd --no-recursion -cf developer.tar.zst --null -T developer.members
sha256sum developer.tar.zst developer.sha256
exit "$sweep"
