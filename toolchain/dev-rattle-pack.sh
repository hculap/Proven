#!/bin/bash
# Run from the isolated, verified $work/external checkout after //:program.
# Package the pinned trial inputs without launching the trial.
set -euo pipefail
out=$(realpath -m "${1:?pass an unused output path for program.dev.tar.gz}")
[[ ! -e $out && ! -L $out ]]
bazel --nosystem_rc --nohome_rc --batch build --define checked=off \
  --lockfile_mode=error --jobs=4 //:program.dev
tree=bazel-bin/program.dev.runfiles
test -s "$tree/_main/program.dev"
test -s "$tree/_main/src/main.rt"
test -s "$tree/rattle+/library/core/core.rti"
test -s "$tree/rattle+/library/std/std.rti"
test -s "$tree/rattle+/bazel/logic.hashes"
test -d "$tree/rattle+/bazel/checked_logic"
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  --dereference --hard-dereference --exclude='./rattle+/rattle' \
  --exclude='./MANIFEST' --exclude='./_repo_mapping' -C "$tree" -cf - . |
  gzip -1n > "$tmp"
ln "$tmp" "$out"
sha256sum "$out"
