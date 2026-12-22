#!/bin/bash
# Source after bootstrap/steps.sh inside the disposable projection only.
# Keep the signed input image untouched. The two Cargo targets start empty.
musl_profile_image=build/musl-profile/x86_64-unknown-linux-musl/release/image

musl_context() {
  [[ $PWD == "$work/copy/rattle" && $(pwd -P) == "$PWD" && -f ../.disposable-observer ]]
  [[ $evidence == "$work/evidence" && $HOME == "$work/home" && $CARGO_NET_OFFLINE == true ]]
  [[ $(id -u) != 0 && $(uname -m) == x86_64 && $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
  [[ $compiler == "$PWD/build/stage5/rattle" && $musl == x86_64-unknown-linux-musl ]]
  [[ $workspace == build/cargo/image && $image == "build/cargo/$musl/release/image" ]]
  [[ $RUSTC_WRAPPER == "$PWD/bootstrap/for-musl.sh" && $LC_ALL == C ]]
  require_plain_files "$compiler" "$image"
  echo "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  $compiler" | sha256sum --strict -c -
  echo "9980da911864f150123f594c692a61f4950289f77c9c538c1fda1681ffd30e01  $image" | sha256sum --strict -c -
  diff -r --no-dereference "$work/upstream/rattle/bootstrap" bootstrap
  cmp "$work/upstream/rattle/bazel/rust.bzl" bazel/rust.bzl
  (
    cd "$work"
    echo "c19540296b3ea8a0d328033ada1a76f5ea017eee7e17a2126ea2ba6fbec5720d  evidence/musl-crates.sha256" | sha256sum --strict -c -
    sha256sum --strict --quiet -c evidence/musl-{rust,crates,toolchain}.sha256
  )
}

musl_sources() (
  cd "$work/copy"
  # Preserve imports, lock files, build scripts and links. The ticket variant
  # is confined to two exact postimages, separate from timing instrumentation.
  python3 -IBS - "$1" <<'PY'
import difflib
import hashlib
import os
import sys
from pathlib import Path

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root)
        if path.is_symlink():
            result[name] = ("link", os.readlink(path))
        elif path.is_file():
            with path.open("rb") as stream:
                result[name] = ("file", hashlib.file_digest(stream, "sha256").digest())
        elif not path.is_dir():
            raise ValueError(f"special file: {name}")
    return result

drained = {
    "antt/crates/antt-meter/src/lib.rs": "2623e24db918f019683fdc212a67e215b53d016b8ebca100621f1e38751fb51d",
    "rattle/compiler/antt-facade/src/check.rs": "3a0f62568fe7b37966916ac95cbbbfe3e28fae5c458d819e6b2ba709001c224f",
}
for directory in ("antt", "rattle/compiler/antt-facade"):
    base = inventory(Path("../upstream") / directory)
    current = inventory(Path(directory))
    for name in sorted(base.keys() | current.keys()):
        old, new = base.get(name), current.get(name)
        if old == new:
            continue
        src = f"{directory}/{name}"
        if sys.argv[1] == "drained":
            if not old or old[0] != "file" or new != ("file", bytes.fromhex(drained.pop(src))):
                raise ValueError(f"unapproved Rust delta in {src}")
        elif (sys.argv[1] != "profile" or name.suffix != ".rs" or name.name == "build.rs"
                or not new or new[0] != "file" or (old and old[0] != "file")):
            raise ValueError(f"unexpected change in {directory}/{name}")
        sys.stdout.writelines(difflib.unified_diff(
            (Path("../upstream") / src).read_text().splitlines(True) if old else [],
            Path(src).read_text().splitlines(True),
            fromfile="upstream/" + src, tofile="copy/" + src))
if sys.argv[1] == "drained" and drained:
    raise ValueError("incomplete meter projection")
PY
)

musl_build() (
  set -euo pipefail
  local role=$1 inputs=$2 note="$evidence/musl-$1" target="$PWD/build/musl-$1"
  musl_context
  mkdir "$note" "$target" build/stage2
  musl_sources "$role" >"$note/source.patch"
  if [[ $role == profile || $role == drained ]]; then
    [[ -s $note/source.patch ]]
    cmp "$image" "build/musl-pristine/$musl/release/image"
    sha256sum --strict --quiet -c "$evidence/musl-pristine/outputs.sha256"
  fi
  # Use original bootstrap ABI generation, with the selected Rattle objects.
  # build_image expects these two inputs specifically under build/stage2.
  require_plain_files "$inputs"/*.{interface,codegen-interface,object}
  sha256sum "$inputs"/*.{interface,codegen-interface,object} >"$note/rattle.sha256"
  cp "$inputs"/*.{interface,codegen-interface} build/stage2/
  source_step "$compiler" build/stage2 compiler/antt shims
  step "$compiler" build/stage2 rattle imports "$inputs"/*.object
  require_plain_files build/stage2/{antt.shims,rattle.imports}
  cp build/stage2/{antt.shims,rattle.imports} "$note/"
  if [[ $role == profile || $role == drained ]]; then
    cmp "$note/antt.shims" "$evidence/musl-pristine/antt.shims"
    cmp "$note/rattle.imports" "$evidence/musl-pristine/rattle.imports"
  fi
  export CARGO_TARGET_DIR="$target"
  # Keep both pinned LLVM workarounds and the workspace's release overflow
  # checks. An altered CPU target is confined to this separately built image.
  if [[ $role == profile && $(<"$here/study.txt") == phase-06 ]]; then
    [[ $RUSTFLAGS == "-Cllvm-args=-opt-disable=ipsccp,argpromotion -Cllvm-args=-opt-bisect-verbose=false" ]]
    RUSTFLAGS+=" -Ctarget-cpu=x86-64-v3"
    (cd ../antt && rustc --target "$musl" -Ctarget-cpu=x86-64-v3 --print cfg) >"$note/target.cfg"
    grep -Fxq 'target_feature="avx2"' "$note/target.cfg"
  fi
  printf '%s\n' "$RUSTFLAGS" >"$note/rustflags"
  if [[ $role == profile && $(<"$here/study.txt") =~ ^phase-(18|25|27)$ ]]; then
    source "$here/pool.sh"
    pool_build
  else
    build_image
  fi
  require_plain_files "$target/$musl/release/image" "$workspace/Cargo.lock"
  cp "$workspace/Cargo.lock" "$note/image.Cargo.lock"
  sha256sum "$note"/{image.Cargo.lock,source.patch,antt.shims,rattle.imports} \
    "$target/$musl/release/image" >"$note/outputs.sha256"
  cat "$note/outputs.sha256"
  echo "f1c2682ae46386952fd0be5120ea784175a7103a78b39f86190bf4869525ed6a  $note/image.Cargo.lock" | sha256sum --strict -c -
  sha256sum --strict --quiet -c "$note/rattle.sha256"
  musl_sources "$role" >"$note/source.after"
  cmp "$note/source.patch" "$note/source.after"
  if [[ $role == pristine ]]; then
    cmp "$image" "$target/$musl/release/image"
  else
    [[ $(sha256sum <"$image") != "$(sha256sum <"$target/$musl/release/image")" ]]
  fi
  mv -T build/stage2 "build/abi-$role"
  musl_context
  echo "$role" >"$note/complete"
)

musl_pristine() (
  set -euo pipefail
  musl_context
  [[ ! -e ../antt && ! -L ../antt && ! -e $workspace && ! -L $workspace ]]
  cp -R "$work/upstream/antt" ../antt
  musl_build pristine build/stage5
)

musl_profile() (
  set -euo pipefail
  [[ $dir == build/profiling && $(<"$evidence/musl-pristine/complete") == pristine ]]
  musl_build profile "$dir"
)

# Optional private checkpoint. No consumer is enabled by producing it.
musl_pack() (
  set -euo pipefail
  musl_context
  [[ $(<"$evidence/musl-pristine/complete") == pristine ]]
  cmp "$image" "build/musl-pristine/$musl/release/image"
  cd build/musl-pristine
  find release "$musl/release" -type f \
    ! -name image ! -name 'image-*' ! -name 'image.d' ! -name 'libantt_facade*' \
    ! -path '*/.fingerprint/antt-facade-*/*' ! -name .cargo-lock -print0 |
    sort -z >"$evidence/musl-deps.paths"
  xargs -0 -r sha256sum -- <"$evidence/musl-deps.paths" >"$evidence/musl-deps.files"
  [[ -s $evidence/musl-deps.files ]]
  tar --no-recursion --hard-dereference --numeric-owner --null -cf - -T "$evidence/musl-deps.paths" |
    zstd -T2 -o "$work/musl-deps.tar.zst"
  (cd "$work" && sha256sum musl-deps.tar.zst >evidence/musl-deps.sha256)
)
