#!/bin/bash
# Engineering profile only. Adjust the amount of *free* memory held inside
# each size pool before returning excess pages to Linux. No kernel changes.
# Work on the regular Cargo copy after the original lay_out_image().
project_pool() {
  local src=bootstrap/image/allocator.rs dst=$workspace/allocator.rs
  local original=e0fdb28e5fbc98b28a1fc543e58d9a2d5a1b66052756acff8ce20709493a0a44
  local adjusted=2f3ed2e551e41e75c4e35eef5b2ec1503cc4d3fe47104dc4a257b49b5eca40a6
  local tests=a8b7cba0301b6f7eeccd853d6bf031d6fe060e2935707418806d7ecf53a0916d
  [[ $role == profile && $workspace == build/cargo/image && $PWD == "$work/copy/rattle" ]]
  [[ $(<"$here/study.txt") =~ ^phase-(18|25|27)$ && -f ../.disposable-observer ]]
  require_plain_files "$src" "$dst" bootstrap/image/allocator/tests.rs
  [[ ! "$src" -ef "$dst" && $(stat -c %h "$dst") == 1 ]]
  echo "$original  $src" | sha256sum --strict -c -
  echo "$tests  bootstrap/image/allocator/tests.rs" | sha256sum --strict -c -
  cmp "$src" "$dst"
  sed 's/^const POOLED: usize = 1 << 23;$/const POOLED: usize = 1 << 27;/' "$src" >"$dst"
  echo "$adjusted  $dst" | sha256sum --strict -c -
  diff -u "$src" "$dst" >"$note/allocator.patch" || [[ $? == 1 ]]
  mkdir "$workspace/allocator"
  install -m 0644 bootstrap/image/allocator/tests.rs "$workspace/allocator/"
  local base=$PWD
  (
    cd ../antt
    for series in "$src" "$dst"; do
      bin="$base/build/allocator-$(dirname "$series" | tr / -)"
      rustc --test --edition=2024 -O -Coverflow-checks=yes --target "$musl" -Clinker=rust-lld \
        "$base/$series" -o "$bin"
      sha256sum "$bin" >>"$note/allocator.tests.sha256"
      "$bin" --test-threads=1 >"$note/$(basename "$bin").log" 2>&1
      grep -F 'test result: ok. 3 passed; 0 failed; 0 ignored' "$note/$(basename "$bin").log"
    done
  )
  sha256sum "$src" "$dst" >"$note/allocator.sha256"
}

pool_build() (
  set -euo pipefail
  echo 'ffd8228d6c60a5ce878bd5f1def279b7d68f07f0bb25121321d05d70961c1917  bootstrap/steps.sh' |
    sha256sum --strict -c -
  # Use only the pinned function, insert the profile step on the Cargo
  # copy, leave upstream, the Rattle bootstrap and pristine pass untouched.
  sed -n '/^build_image() {$/,/^}$/p' bootstrap/steps.sh |
    sed '/^  lay_out_image$/a\  project_pool' >"$note/pool-image.sh"
  [[ $(grep -c '^  project_pool$' "$note/pool-image.sh") == 1 ]]
  source "$note/pool-image.sh"
  build_image
  sha256sum --strict -c "$note/allocator.sha256"
)
