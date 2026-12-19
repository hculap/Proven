#!/bin/bash
# Resolve dependencies in a newly fetched work directory. Do not execute a test.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
source "$repo/toolchain/pins.env"
work=$PWD
export HOME=$work/home PATH="$work/home/bin:$work/home/.cargo/bin:/usr/bin:/bin:/usr/sbin"
exec > >(tee evidence/resolve.log) 2>&1
cd upstream/rattle
git diff --exit-code HEAD
test ! -e user.bazelrc
test "$(cat .bazelversion)" = "$BAZEL"
bazel_cmd=(bazel --nosystem_rc --nohome_rc --batch)
"${bazel_cmd[@]}" fetch --define checked=off --lockfile_mode=error \
  //tests/programs/cat //tests/library/net:sockets_test //tests/programs/linux/tcp:tcp_test
cd "$work"
mkdir external
cp -R upstream/rattle/tests/outside/{BUILD.bazel,src} external/
cp "$repo"/{.bazelversion,.bazelrc} external/
sed 's|path = "upstream/rattle"|path = "../upstream/rattle"|' "$repo/MODULE.bazel" > external/MODULE.bazel
cd external
if [[ -f $repo/MODULE.bazel.lock ]]; then
  cp "$repo/MODULE.bazel.lock" .
  mode=error
else
  mode=update
fi
"${bazel_cmd[@]}" fetch --define checked=off --lockfile_mode="$mode" //:program
cp MODULE.bazel* "$work/evidence/"
sha256sum MODULE.bazel* .bazelrc .bazelversion BUILD.bazel src/main.rt > "$work/evidence/external.sha256"
cd "$work"
git -C upstream diff --exit-code HEAD
find home/.cache/bazel/_bazel_*/cache -type f -print0 | sort -z | xargs -0 -r sha256sum > evidence/repository-cache.sha256
