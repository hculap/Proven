#!/bin/bash
# Stage pinned offline build inputs only. Never copy a Bazel output base,
# action cache, user home or a .git directory into the distributed SDK.
set -euo pipefail
export LC_ALL=C
here=$(realpath "$(dirname "$0")")
source "$here/../pins.env"
source "$here/zig.env"
work=$(realpath "$1")
dest=$(realpath -m "$2")
cd "$work"
test ! -e "$dest" && test ! -L "$dest"
test "$(git -C upstream rev-parse HEAD)" = "$RATTLE_REV"
test "$(git -C upstream rev-parse HEAD^{tree})" = "$RATTLE_TREE"
git -C upstream diff --exit-code HEAD
test -z "$(git -C upstream status --porcelain --untracked-files=normal)"
sha256sum --strict -c evidence/bazel.sha256
bazel_bin=home/.cache/bazelisk/downloads/sha256/$BAZEL_SHA256/bin/bazel
echo "$BAZEL_SHA256  $bazel_bin" | sha256sum --strict -c
mkdir -p "$dest"/{bin,lib/upstream,lib/repos/content_addressable/sha256}
install -m 555 "$bazel_bin" "$dest/bin/bazel"
echo "$ZIG_SHA256  zig.tar.xz" | sha256sum --strict -c
mkdir "$dest/lib/zig"
tar -xJf zig.tar.xz --strip-components=1 -C "$dest/lib/zig"
test -s "$dest/lib/zig/LICENSE"
install -m 555 "$here/cc" "$dest/bin/cc"
ln -s cc "$dest/bin/cpp"
ln -s cc "$dest/bin/ld"
git -C upstream archive --format=tar HEAD | tar -C "$dest/lib/upstream" -xf -
(
  cd "$dest/lib/upstream"
  sha256sum --strict -c "$here/../upstream.sha256"
  sha256sum --strict -c "$here/../premises.sha256"
  [[ $(find . -type l | wc -l) == 1281 ]]
  test -z "$(find . -xtype l -print -quit)"
)
(
  sources=(home/.cache/bazel/_bazel_*/cache/repos/v1/content_addressable/sha256)
  [[ ${#sources[@]} == 1 ]]
  cd "${sources[0]}"
  sha256sum --quiet --strict -c "$here/repositories.sha256"
  while read -r hash file; do
    [[ "$file" =~ ^[0-9a-f]{64}/(file|id-[0-9a-f]{64})$ && -f $file && ! -L $file ]]
    [[ "$file" != */file || "$file" == "$hash/file" ]]
    install -D -m 444 "$file" "$dest/lib/repos/content_addressable/sha256/$file"
  done < "$here/repositories.sha256"
  cd "$dest/lib/repos/content_addressable/sha256"
  sha256sum --quiet --strict -c "$here/repositories.sha256"
)
# rules_cc 0.2.18 requires the archiver, nm, objdump and strip as well as a
# compiler, preprocessor and linker. Use the actual pinned Rust LLVM tools.
llvm=de1ee71ba3231e13685acab396cc74dfed4b7c56f57fc2181b2b072db8e5b66c
archive=$dest/lib/repos/content_addressable/sha256/$llvm/file
grep -F "\"2026-08-15/llvm-tools-nightly-x86_64-unknown-linux-gnu.tar.gz\": \"$llvm\"" "$dest/lib/upstream/rattle/MODULE.bazel"
echo "$llvm  $archive" | sha256sum --strict -c
mkdir -p "$dest/lib/llvm"
tar -xzf "$archive" -C "$dest/lib/llvm" --strip-components=5 \
  llvm-tools-nightly-x86_64-unknown-linux-gnu/llvm-tools-preview/lib/rustlib/x86_64-unknown-linux-gnu
for tool in ar nm objdump strip objcopy; do
  ln -s "../lib/llvm/bin/llvm-$tool" "$dest/bin/$tool"
  test -x "$dest/bin/$tool"
done
du -sh "$dest"/{bin,lib/upstream,lib/repos,lib/zig,lib/llvm}
