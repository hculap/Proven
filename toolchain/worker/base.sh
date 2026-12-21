#!/bin/bash
# Rebuild the unmodified compiler with itself to bind a set of linkable inputs.
# This is a bootstrap operation. No application is built or credited here.
set -euo pipefail
here=$(realpath "$(dirname "$0")/..")
source "$here/pins.env"
work=$PWD
evidence=$work/evidence
[[ $(id -u) != 0 && $(uname -m) == x86_64 && $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
ss -lntup >"$evidence/listeners"
cd upstream
test "$(git rev-parse HEAD)" = "$RATTLE_REV"
test "$(git rev-parse HEAD^{tree})" = "$RATTLE_TREE"
sha256sum --strict -c "$here/upstream.sha256"
cd rattle
test ! -e build
echo "cc95bceeefff67585a995f2a26d63bd8254bf6ab7dd194ff06d9dbe2a3a4dcdb  $work/checkpoint/checkpoint.tar.zst" | sha256sum --strict -c -
tar --zstd --keep-old-files -xf "$work/checkpoint/checkpoint.tar.zst"
sha256sum --strict -c build/generated.sha256
compiler=$work/compiler/rattle
echo "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  $compiler" | sha256sum --strict -c -
source bootstrap/steps.sh
mkdir build/stage5
sha256sum "$image" "$compiler" compiler/cli/rattle/profile.txt >"$evidence/base-inputs.sha256"
optimize "$compiler" build/stage5 -O3 --profile compiler/cli/rattle/profile.txt
link "$compiler" build/stage5 rattle --image "$image"
cmp "$compiler" build/stage5/rattle
sha256sum build/stage5/rattle | tee "$evidence/identity.sha256"
sha256sum --strict -c "$evidence/base-inputs.sha256"
sha256sum --strict -c build/generated.sha256
git diff --exit-code HEAD
git -C .. diff --exit-code HEAD
[[ -z $(git -C .. status --porcelain --untracked-files=all) ]]
targets=(build/stage5 build/compiler build/generated.sha256 "$image")
find "${targets[@]}" -type f -print0 | sort -z | xargs -0 sha256sum -- >"$evidence/objects.sha256"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "${targets[@]}" | zstd -T2 -o "$work/base.tar.zst"
sha256sum "$work/base.tar.zst" | tee "$evidence/base.sha256"
