#!/bin/bash
# Called offline after cycle/rust.sh inspect in a fresh hosted guest.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && $CARGO_NET_OFFLINE == true && -z ${GH_TOKEN-} ]]
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/rust-build
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
exec > >(tee evidence/extension-build.log) 2>&1
cd "$repo/tools/proven"
rustc -vV
cargo -V
sha256sum "$(rustup which rustc)" "$(rustup which cargo)" Cargo.lock
cargo build --locked --offline --bin proven-inspect --example adjudicate \
  --message-format=json >"$work/evidence/extension-build.jsonl"
rlib() {
    jq -ser --arg name "$1" '
      [.[] | select(.reason=="compiler-artifact" and .target.name==$name)
       | .filenames[] | select(endswith(".rlib"))]
      | if length==1 then .[0] else error("ambiguous dependency") end' \
        "$work/evidence/extension-build.jsonl"
}
mapfile -t links < <(jq -sr '
    [.[] | select(.reason=="compiler-artifact") | .filenames[]
      | "-Ldependency=" + (split("/")[:-1] | join("/"))] | unique[]' \
    "$work/evidence/extension-build.jsonl")
rustc --edition=2024 -Dwarnings --extern proven="$(rlib proven)" \
    --extern serde_json="$(rlib serde_json)" "${links[@]}" \
    "$repo/toolchain/trials/extension/inspect.rs" -o "$work/extension-inspect"
install -m 0500 "$CARGO_TARGET_DIR/debug/examples/adjudicate" "$work/adjudicate"
cd "$work"
sha256sum --strict -c evidence/inspect.sha256
sha256sum adjudicate extension-inspect > evidence/extension-build.sha256
