#!/bin/bash
# Engineering only. Reproduce the original Rust image, then build a separate
# image with a scoped file lifetime. No kernel changes or new foreign entries.
set -euo pipefail
umask 077
here=$(realpath "$(dirname "$0")")
worker_root=$(dirname "$here")
source "$here/../../pins.env"
[[ $(<"$here/build.txt") == activation-03 ]]
work=$PWD
evidence=$work/evidence
[[ $(id -u) != 0 && $(uname -m) == x86_64 && $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
ss -lntup >"$evidence/listeners"
pristine() (
  cd "$work/upstream"
  [[ $(git rev-parse HEAD) == "$RATTLE_REV" && $(git rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
  [[ -z $(git status --porcelain --untracked-files=all) ]]
  sha256sum --strict --quiet -c "$here/../../upstream.sha256"
)
pristine
echo "87af93174a1111d980a4b0d3f626ebe696cd3991c07f078a59dc1a1886356e5e  objects/base.tar.zst" | sha256sum --strict -c -
mkdir copy
touch copy/.disposable-observer
cp -R upstream/rattle copy/rattle
cd copy/rattle
test ! -e build
tar --zstd --keep-old-files -xf "$work/objects/base.tar.zst"
compiler=$PWD/build/stage5/rattle
echo "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  $compiler" | sha256sum --strict -c -
source bootstrap/steps.sh
echo "9980da911864f150123f594c692a61f4950289f77c9c538c1fda1681ffd30e01  $image" | sha256sum --strict -c -
grep '  build/compiler/' build/generated.sha256 | sha256sum --strict -c -
test "$(hash_compiler)" = 178810e5606b0129
sha256sum "$image" "$compiler" compiler/cli/rattle/profile.txt >"$evidence/base-inputs.sha256"
source "$here/../musl.sh"
musl_pristine
python3 -IBS "$here/project.py" >"$evidence/activation.sources"
python3 -IBS "$here/../claims/project.py" --ticket-v2 >"$evidence/claims.sources"
cmp "$here/projected.sha256" "$evidence/claims.sources"
echo "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f  $evidence/claims.sources" | sha256sum --strict -c -
python3 -IBS "$worker_root/general/project.py" >"$evidence/general.sources"
cmp "$worker_root/general/projected.sha256" "$evidence/general.sources"
python3 -IBS "$worker_root/drained/project.py" >"$evidence/drained.sources"
cmp "$worker_root/drained/projected.sha256" "$evidence/drained.sources"
# Upstream computes source identities over Rattle only. Include the exact
# Rust delta before the normal bootstrap compiler identity generation.
printf '\n// Proven report lifetime %s\n' "$(sha256sum <"$evidence/drained.sources" | cut -c1-64)" \
    >>compiler/cli/rattle/src/main.rt
for src in compiler/base/src/{lib,item,item/claims}.rt compiler/cli/rattle/src/{proofs,main}.rt; do
  sha256sum "$src" >>"$evidence/projection.sha256"
  diff -u "$work/upstream/rattle/$src" "$src" >>"$evidence/source.patch" || [[ $? == 1 ]]
done
cmp "$work/upstream/rattle/compiler/cli/src/header.rt" compiler/cli/src/header.rt
hash_compiler >"$evidence/projected-source.txt"
identity=$(<"$evidence/projected-source.txt")
[[ $identity =~ ^[0-9a-f]{16}$ && $identity != 178810e5606b0129 ]]
compiler/cli/source-hash/quote.sh <"$evidence/projected-source.txt" >build/compiler/cli/source-hash/src/lib.rt
dir=build/ticket
mkdir "$dir"
optimize "$compiler" "$dir" -O3 --profile compiler/cli/rattle/profile.txt
test "$(<"$evidence/musl-pristine/complete")" = pristine
musl_build drained "$dir"
test "$(<"$evidence/musl-drained/complete")" = drained
sidecar=build/musl-drained/$musl/release/image
sha256sum "$sidecar" >"$evidence/sidecar.sha256"
link "$compiler" "$dir" rattle --image "$sidecar"
sha256sum --strict -c "$evidence/sidecar.sha256"
sha256sum --strict --quiet -c "$evidence/musl-drained/outputs.sha256"
test "$(hash_compiler)" = "$identity"
test -x "$dir/rattle"
[[ $(sha256sum <"$compiler") != "$(sha256sum <"$dir/rattle")" ]]
sha256sum --strict -c "$evidence/base-inputs.sha256"
sha256sum --strict -c "$evidence/projection.sha256"
pristine
install -m 0555 "$dir/rattle" "$work/worker"
cd "$work"
sha256sum worker | tee evidence/identity.sha256
readelf -hl worker >evidence/elf.log
grep -q 'X86-64' evidence/elf.log
if grep -q INTERP evidence/elf.log; then exit 6; fi
