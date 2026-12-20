#!/bin/bash -p
# Inside the standard non-root build guest. Dependencies were fetched ahead of isolation.
set -euo pipefail
umask 077
repo=/home/runner/work/Proven/Proven
work=$repo/out/build
[[ $PWD == "$work" && $EUID != 0 && $CARGO_NET_OFFLINE == true && -z ${GH_TOKEN-} ]]
[[ $(awk -F: 'NR>2 {gsub(" ","",$1); print $1}' /proc/net/dev) == lo ]]
"$repo/toolchain/host.sh"
source "$repo/toolchain/pins.env"
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/rust-build CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_OPT_LEVEL=2
cd "$repo/tools/proven"
rustc -vV
cargo -V
sha256sum "$(rustup which rustc)" "$(rustup which cargo)" Cargo.toml Cargo.lock
cargo tree --locked --offline
cargo test --locked --offline --example adjudicate
cargo build --locked --offline --example adjudicate --message-format=json >"$work/package/build.jsonl"
path=$(jq -ser '[.[] | select(.reason=="compiler-artifact" and .target.kind==["example"] and .target.name=="adjudicate" and .executable!=null) | .executable] | if length==1 then .[0] else error("invalid build") end' "$work/package/build.jsonl")
[[ $path == "$work/rust-build/debug/examples/adjudicate" && -f $path && ! -L $path ]]
install -m 0500 "$path" "$work/package/adjudicate"
sha256sum "$path" "$work/package/adjudicate"
# Refusal is a diagnostic control only. No docket, state or release can be created.
exit_code=0
"$work/package/adjudicate" release invalid >"$work/package/refusal.stdout" 2>"$work/package/refusal.stderr" || exit_code=$?
[[ $exit_code == 3 && ! -s "$work/package/refusal.stdout" && -s "$work/package/refusal.stderr" ]]
echo "$exit_code" >"$work/package/refusal.exit"
