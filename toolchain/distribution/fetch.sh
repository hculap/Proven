#!/bin/bash
# Finish resolving the names used by SDK staging. Run in the connected
# input-only phase, after cycle/prepare.sh and cycle/rust.sh fetch.
set -euo pipefail
umask 022
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} ]]
[[ ! -e evidence/distribution-fetch.log && ! -e upstream/rattle/build/notices ]]
exec > >(tee evidence/distribution-fetch.log) 2>&1
export LC_ALL=C HOME=$work/home PATH="$work/home/bin:$work/home/.cargo/bin:/usr/bin:/bin:/usr/sbin"
export RUSTUP_TOOLCHAIN=$RUST BAZELISK_VERIFY_SHA256=$BAZEL_SHA256

[[ $(git -C upstream rev-parse HEAD) == "$RATTLE_REV" ]]
[[ $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
sha256sum --strict -c evidence/bazel.sha256
echo "$RUST_MANIFEST_SHA256  rust.toml" | sha256sum --strict -c
echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
# External //:program alone does not fetch all of the locked repository
# inputs. Use M0's additional upstream targets before entering the guest.
(
  cd upstream/rattle
  [[ ! -e user.bazelrc && ! -L user.bazelrc && $(<.bazelversion) == "$BAZEL" ]]
  bazel --nosystem_rc --nohome_rc --batch fetch --define checked=off --lockfile_mode=error \
    //tests/programs/cat //tests/library/net:sockets_test //tests/programs/linux/tcp:tcp_test
)
(
  caches=(home/.cache/bazel/_bazel_*/cache/repos/v1/content_addressable/sha256)
  [[ ${#caches[@]} == 1 ]]
  cd "${caches[0]}"
  sha256sum --strict --quiet -c "$repo/toolchain/sdk/repositories.sha256"
)
"$repo/toolchain/sdk/fetch.sh"
rustup target add "$MUSL" --toolchain "$RUST"
"$repo/toolchain/m0/notices.sh"
sha256sum --strict -c "$repo/toolchain/distribution/notices.sha256"
git -C upstream diff --exit-code HEAD
# A subsequent prepared CLI run on this job measures this larger input set.
test ! -e evidence/repository-cache.initial.sha256
mv evidence/repository-cache.sha256 evidence/repository-cache.initial.sha256
find home/.cache/bazel/_bazel_*/cache -type f -print0 | sort -z | xargs -0 -r sha256sum > evidence/repository-cache.sha256
echo "Resolved pinned SDK inputs and notices"
