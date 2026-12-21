#!/bin/bash
# Keep the raw application, launcher, operator controls and closed evidence.
# Exclude download assets, temporary homes and toolchain workspaces.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(dirname "$(realpath "$0")")
cd out
[[ $PWD == "$(realpath .)" && ! -L developer && -d developer/evidence ]]
[[ ! -e developer.tar.zst && ! -e developer.sha256 ]]
{
    find -P developer/evidence -type f -print0
    if [[ -d developer/state ]]; then
        find -P developer/state -regextype posix-extended -type f \
            -regex 'developer/state/(guest/my-api|controller/development|guest/cache/proven/[^/]+/development)/.+' \
            -print0
        python3 -IBS "$here/closed.py" developer/state
    fi
} | sort -zu > developer.members
xargs -0 -r sha256sum -- <developer.members >developer.sha256
printf 'developer.sha256\0' >>developer.members
tar --hard-dereference --zstd --no-recursion -cf developer.tar.zst --null -T developer.members
sha256sum developer.tar.zst developer.sha256
