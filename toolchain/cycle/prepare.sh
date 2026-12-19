#!/bin/bash
# New operator build with a verified binary and original upstream proof inputs.
# Does not bootstrap or import any application outputs from another run.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} ]]
exec > >(tee evidence/prepare.log) 2>&1
export HOME=$work/home PATH="$work/home/bin:/usr/bin:/bin:/usr/sbin"
mkdir -p home/bin
"$repo/toolchain/host.sh" | tee evidence/machine.txt
git init --quiet upstream
git -C upstream remote add origin "$RATTLE_REPOSITORY"
git -C upstream fetch --no-tags --depth=1 origin "$RATTLE_REV"
git -C upstream checkout --detach "$RATTLE_REV"
[[ $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
test -z "$(git -C upstream status --porcelain)"
(cd upstream && sha256sum --strict -c "$repo/toolchain/upstream.sha256" && sha256sum --strict -c "$repo/toolchain/premises.sha256")
git -C upstream ls-files -s | awk '$1=="120000" {n++} END {print "symlinks",n; exit n!=1281}'
test -z "$(find upstream -xtype l -print -quit)"
curl --proto '=https' --proto-redir '=https' --retry 4 -fsSL \
  "https://github.com/bazelbuild/bazelisk/releases/download/v$BAZELISK/bazelisk-linux-amd64" -o home/bin/bazel
echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
chmod 555 home/bin/bazel
mkdir external
cp -R upstream/rattle/tests/outside/{BUILD.bazel,src} external/
cp "$repo"/{.bazelversion,.bazelrc,MODULE.bazel.lock} external/
sed 's|path = "upstream/rattle"|path = "../upstream/rattle"|' "$repo/MODULE.bazel" > external/MODULE.bazel
(
  cd external
  export BAZELISK_VERIFY_SHA256="$BAZEL_SHA256"
  bazel --nosystem_rc --nohome_rc --batch fetch --define checked=off --lockfile_mode=error //:program
  sha256sum MODULE.bazel* .bazelrc .bazelversion BUILD.bazel src/main.rt > "$work/evidence/external.sha256"
)
echo "$BAZEL_SHA256  home/.cache/bazelisk/downloads/sha256/$BAZEL_SHA256/bin/bazel" | tee evidence/bazel.sha256 | sha256sum --strict -c
find home/.cache/bazel/_bazel_*/cache -type f -print0 | sort -z | xargs -0 -r sha256sum > evidence/repository-cache.sha256
cp "$repo/toolchain/"{compiler.lock.json,library.lock.json,pins.env} evidence/
compiler=$(jq -er .compilerSha256 evidence/compiler.lock.json)
[[ $compiler =~ ^[0-9a-f]{64}$ ]]
echo "$compiler  ../incoming/rattle" | sha256sum --strict -c
test ! -e upstream/rattle/build/rattle
install -D -m 555 ../incoming/rattle upstream/rattle/build/rattle
mv "$repo/out/stdlib/ready/library-cache" "$work/upstream-cache"
git -C upstream diff --exit-code HEAD
