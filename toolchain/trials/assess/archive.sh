#!/bin/bash -p
# Pack issued grants, commands and full run trees even when a prior stage stopped.
set -euo pipefail
umask 077
mkdir -p out/study/{evidence,state}
if [[ -d out/build/evidence ]]; then
    cp -a out/build/evidence out/study/evidence/rust
fi
cd out/study
printf '%s %s %s\n' "$GITHUB_SHA" "$GITHUB_JOB" "$TRIAL" > state/archive-identity.txt
df -B1 . > evidence/free-space.txt
list="$PWD/members"
find evidence -type f -print0 >"$list"
find state -type f \
    ! -path 'state/tmp/*' ! -path 'state/guest/cache/*' \
    ! -path '*/home/.cache/bazel/*' ! -path '*/home/.cache/bazelisk/*' \
    -print0 >>"$list"
sort -zu "$list" | xargs -0 -r sha256sum >checksums.txt
printf 'checksums.txt\0' >>"$list"
tar --hard-dereference --zstd -cf assessment.tar.zst --no-recursion --null -T "$list"
sha256sum assessment.tar.zst
