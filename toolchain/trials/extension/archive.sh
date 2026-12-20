#!/bin/bash -p
# Include failures. The separately authenticated old trial archive is never republished.
set -euo pipefail
umask 077
mkdir -p out/build/{state,evidence}
cd out/build
printf '%s %s %s\n' "$GITHUB_SHA" "$GITHUB_JOB" "$TRIAL" >state/archive-identity.txt
df -B1 . > evidence/free-space.txt
find state evidence -type f -print0 | sort -z >members
xargs -0 -r sha256sum <members >checksums.txt
printf 'checksums.txt\0' >>members
tar --hard-dereference --zstd -cf extension.tar.zst --no-recursion --null -T members
sha256sum extension.tar.zst
