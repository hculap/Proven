#!/bin/bash
# Unit study in an offline, disposable phase-20 ARM validation tree. Inputs
# are the exact projection and matching pinned Cargo dependency products.
set -euo pipefail
set -C
here=$(dirname "$(realpath "$0")")
root=$(realpath "$1")
build=$(realpath "$2")
src=antt/crates/antt-elab/src/session/below.rs
[[ -f $root/.disposable-observer && ! -d $root/.git && ! -e $root/antt/.git ]]
[[ $(sha256sum <"$root/$src"|cut -c1-64) == "$(awk -v k="$src" '$2==k{print $1}' "$here/projected.sha256")" ]]
[[ $(tail -1 "$root/$src") == '}' ]]
[[ $(grep -c '^pub mod measured_parts {$' "$root/$src") == 1 ]]
# The production Rust module has no other elab dependencies. Compile all of
# it with the original Rust libraries and one test inside its private scope.
{ sed -n '/^pub mod measured_parts {/,$p' "$root/$src" | sed '$d'
  cat "$here/controls.rs"
  echo '}'
} >isolate.rs
sha256sum isolate.rs
declare -a opts
for f in "$build"/debug/build/*/*/out; do opts+=("-Ldependency=$f"); done
for crate in antt_text antt_formats serde_json; do
  f=("$build"/debug/build/*/*/out/lib${crate}-*.rlib)
  [[ ${#f[@]} == 1 && -f $f ]]
  opts+=("--extern" "$crate=$f")
done
[[ ! -e isolate && ! -L isolate ]]
rustc --edition 2024 --test isolate.rs -o isolate "${opts[@]}"
./isolate --nocapture --test-threads=1
