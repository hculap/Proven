#!/bin/bash
# Keep the raw application, launcher, operator controls and closed evidence.
# Exclude download assets, temporary homes and toolchain workspaces.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(dirname "$(realpath "$0")")
cd out
[[ $PWD == "$(realpath .)" && ! -L iteration && -d iteration/evidence ]]
[[ ! -e iteration.tar.zst && ! -e iteration.sha256 ]]
{
    find -P iteration/evidence -type f -print0
    if [[ -d iteration/state ]]; then
        find -P iteration/state -regextype posix-extended -type f \
            -regex 'iteration/state/(guest/my-api|guest/previous|controller/development|guest/cache/proven/[^/]+/development)/.+' \
            -print0
        python3 -IBS "$here/../developer/closed.py" iteration/state
        if [[ ${SUITE:-} == admission && -f iteration/evidence/experiment.json ]]; then
            find -P iteration/state/guest -regextype posix-extended -type f \
              -regex 'iteration/state/guest/(admission-controls|cache/proven/[a-f0-9]{64}/(records|latest))/.+' \
              -print0
        fi
    fi
} | sort -zu > iteration.members
xargs -0 -r sha256sum -- <iteration.members >iteration.sha256
printf 'iteration.sha256\0' >>iteration.members
tar --hard-dereference --zstd --no-recursion -cf iteration.tar.zst --null -T iteration.members
sha256sum iteration.tar.zst iteration.sha256
