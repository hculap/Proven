#!/bin/bash
# Called only by toolchain/guest.sh after the pinned Rust dependencies were fetched.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && $CARGO_NET_OFFLINE == true && -z ${GH_TOKEN-} ]]
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/rust-build
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_PROFILE_DEV_DEBUG=0
cd "$repo/tools/proven"
rustc -vV
cargo -V
sha256sum "$(rustup which rustc)" "$(rustup which cargo)" Cargo.lock
cargo tree --locked --offline
cargo build --locked --offline --example adjudicate
install -m 0500 "$CARGO_TARGET_DIR/debug/examples/adjudicate" "$work/adjudicate"
cd "$work"
sha256sum adjudicate >evidence/adjudicate.sha256
