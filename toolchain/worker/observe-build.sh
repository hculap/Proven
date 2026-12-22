#!/bin/bash
# Build a disposable phase timer. This is separate from the pinned SDK.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
source "$here/../pins.env"
work=$PWD
evidence=$work/evidence
[[ $(id -u) != 0 && $(uname -m) == x86_64 && $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
ss -lntup >"$evidence/listeners"
pristine() (
  cd "$work/upstream"
  [[ $(git rev-parse HEAD) == "$RATTLE_REV" && $(git rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
  [[ -z $(git status --porcelain --untracked-files=all) ]]
  sha256sum --strict --quiet -c "$here/../upstream.sha256"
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
grep '  build/compiler/' build/generated.sha256 | sha256sum --strict -c -
test "$(hash_compiler)" = 178810e5606b0129
sha256sum "$image" "$compiler" compiler/cli/rattle/profile.txt >"$evidence/base-inputs.sha256"
source "$here/musl.sh"
musl_pristine
musl_pack
python3 -IBS "$here/interior.py"
if [[ $(<"$here/study.txt") =~ ^phase-(0[789]|(1[0-9]|2[0-5]|27))$ ]]; then
  python3 -IBS "$here/session.py"
fi
projection=(compiler/cli/rattle/src/{proofs,main}.rt)
if [[ $(<"$here/study.txt") =~ ^phase-(1[0-9]|2[0-5]|27)$ ]]; then
  python3 -IBS "$here/claims/project.py" >"$evidence/claims.sources"
  cmp "$here/claims/projected.sha256" "$evidence/claims.sources"
  projection+=(compiler/base/src/{lib,item,item/claims}.rt)
fi
if [[ $(<"$here/study.txt") =~ ^phase-(1[12579]|2[0-4])$ ]]; then
  python3 -IBS "$here/wire/project.py" >"$evidence/decoder.sources"
  cmp "$here/wire/projected.sha256" "$evidence/decoder.sources"
  printf '\n// SDK wire tables %s\n' "$(sha256sum <"$evidence/decoder.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") =~ ^phase-1[25]$ ]]; then
  python3 -IBS "$here/prefix/project.py" >"$evidence/prefix.sources"
  cmp "$here/prefix/projected.sha256" "$evidence/prefix.sources"
  printf '\n// SDK wire nodes %s\n' "$(sha256sum <"$evidence/prefix.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-08 ]]; then
  python3 -IBS "$here/decoded/project.py" >"$evidence/decoder.sources"
  cmp "$here/decoded/projected.sha256" "$evidence/decoder.sources"
  # Include this Rust projection in the Rattle source identifier as well.
  printf '\n// Decoded input study %s\n' "$(sha256sum <"$evidence/decoder.sources" | cut -d' ' -f1)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-09 ]]; then
  python3 -IBS "$here/lower-ram/project.py" >"$evidence/decoder.sources"
  cmp "$here/lower-ram/projected.sha256" "$evidence/decoder.sources"
  # Include this Rust projection in the Rattle source identifier as well.
  printf '\n// Lower input study %s\n' "$(sha256sum <"$evidence/decoder.sources" | cut -d' ' -f1)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-04b ]]; then
  python3 -IBS "$here/lower.py"
fi
if [[ $(<"$here/study.txt") == phase-05 ]]; then
  python3 -IBS "$here/hot/project.py"
fi
if [[ $(<"$here/study.txt") == phase-06 ]]; then
  # Bind this engineering projection to its target. The original source
  # identifier, pristine compiler and Cargo settings must remain distinct.
  cat >>compiler/antt-facade/src/check.rs <<'RUST'

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi2", target_feature = "fma")))]
compile_error!("the selected timing image needs the v3 target");
RUST
fi
if [[ $(<"$here/study.txt") =~ ^phase-(1[3468]|25|27)$ ]]; then
  python3 -IBS "$here/meter/project.py" >"$evidence/meter.sources"
  cmp "$here/meter/projected.sha256" "$evidence/meter.sources"
  printf '\n// SDK call timers %s\n' "$(sha256sum <"$evidence/meter.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-15 ]]; then
  python3 -IBS "$here/layout/project.py" >"$evidence/layout.sources"
  cmp "$here/layout/projected.sha256" "$evidence/layout.sources"
  printf '\n// SDK wire layout %s\n' "$(sha256sum <"$evidence/layout.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-16 ]]; then
  python3 -IBS "$here/detail/project.py" >"$evidence/detail.sources"
  cmp "$here/detail/clocks.sha256" "$evidence/detail.sources"
  python3 -IBS "$here/detail/rowmeter.py" >"$evidence/rows.sources"
  cmp "$here/detail/rowmeter.sha256" "$evidence/rows.sources"
  printf '\n// SDK call detail %s and shelf reads %s\n' \
      "$(sha256sum <"$evidence/detail.sources" | cut -c1-64)" \
      "$(sha256sum <"$evidence/rows.sources" | cut -c1-64)" >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-17 ]]; then
  python3 -IBS "$here/scout/project.py" >"$evidence/scout.sources"
  cmp "$here/scout/projected.sha256" "$evidence/scout.sources"
fi
if [[ $(<"$here/study.txt") =~ ^phase-(18|25|27)$ ]]; then
  printf '\n// Free span profile %s\n' "$(sha256sum <"$here/pool.sh" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") =~ ^phase-(19|21)$ ]]; then
  python3 -IBS "$here/groups/project.py" >"$evidence/groups.sources"
  cmp "$here/groups/projected.sha256" "$evidence/groups.sources"
  printf '\n// SDK independent admission sets %s\n' "$(sha256sum <"$evidence/groups.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-20 ]]; then
  python3 -IBS "$here/rows/project.py" >"$evidence/rows.sources"
  cmp "$here/rows/projected.sha256" "$evidence/rows.sources"
  printf '\n// SDK parsed row study %s\n' "$(sha256sum <"$evidence/rows.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-21 ]]; then
  python3 -IBS "$here/shape/project.py" >"$evidence/shape.sources"
  cmp "$here/shape/projected.sha256" "$evidence/shape.sources"
  printf '\n// SDK membership digest study %s\n' "$(sha256sum <"$evidence/shape.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-22 ]]; then
  python3 -IBS "$here/closure/project.py" >"$evidence/closure.sources"
  cmp "$here/closure/projected.sha256" "$evidence/closure.sources"
  printf '\n// Fresh SDK hand projection %s\n' "$(sha256sum <"$evidence/closure.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-24 ]]; then
  python3 -IBS "$here/native/project.py" >"$evidence/native.sources"
  cmp "$here/native/projected.sha256" "$evidence/native.sources"
  printf '\n// Native SDK link study %s\n' "$(sha256sum <"$evidence/native.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
if [[ $(<"$here/study.txt") == phase-27 ]]; then
  python3 -IBS "$here/providers/project.py" >"$evidence/providers.sources"
  cmp "$here/providers/projected.sha256" "$evidence/providers.sources"
  printf '\n// Native SDK providers study %s\n' "$(sha256sum <"$evidence/providers.sources" | cut -c1-64)" \
      >>compiler/cli/rattle/src/main.rt
fi
hash_compiler >"$evidence/projected-source.txt"
test "$(<"$evidence/projected-source.txt")" != 178810e5606b0129
cmp "$work/upstream/rattle/compiler/cli/src/header.rt" compiler/cli/src/header.rt
compiler/cli/source-hash/quote.sh <"$evidence/projected-source.txt" >build/compiler/cli/source-hash/src/lib.rt
for src in "${projection[@]}"; do
  sha256sum "$src" >>"$evidence/projection.sha256"
  diff -u "$work/upstream/rattle/$src" "$src" >>"$evidence/source.patch" || [[ $? == 1 ]]
done
dir=build/profiling
if [[ $(<"$here/study.txt") =~ ^phase-(1[0-9]|2[0-5]|27)$ ]]; then
  # Changes to base can affect inlined code throughout the toolchain.
  mkdir "$dir"
  optimize "$compiler" "$dir" -O3 --profile compiler/cli/rattle/profile.txt
else
  cp -R build/stage5 "$dir"
  for crate in compiler/cli/source-hash:compiler_source compiler/cli compiler/cli/rattle; do
    echo "Regenerating $crate"
    for step_name in interface codegen-interface bodies; do
      source_step "$compiler" "$dir" "$crate" "$step_name"
    done
    optimize_crate "$compiler" "$dir" "$crate" -O3 --profile compiler/cli/rattle/profile.txt
  done
fi
musl_profile
if [[ $(<"$here/study.txt") == phase-27 ]]; then
  echo "0e6cf6ae7d05840791859a90b49f602bb5d188be606bdc3bd46ce642f542dbdb  $evidence/musl-profile/source.patch" | sha256sum --strict -c -
fi
link "$compiler" "$dir" rattle --image "$musl_profile_image"
test "$(hash_compiler)" = "$(<"$evidence/projected-source.txt")"
test -x "$dir/rattle"
[[ $(sha256sum <"$compiler") != "$(sha256sum <"$dir/rattle")" ]]
install -m 0555 "$dir/rattle" "$work/profile-driver"
sha256sum "$work/profile-driver" | tee "$evidence/identity.sha256"
sha256sum --strict -c "$evidence/base-inputs.sha256"
sha256sum --strict -c "$evidence/projection.sha256"
pristine
