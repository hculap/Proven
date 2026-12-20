#!/bin/bash
# Prepare the locked Rust host outside the guest. Build only in the guest.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} ]]
export HOME=$work/home PATH="$work/home/.cargo/bin:/usr/bin:/bin"
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/rust-build CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
case "$1" in
  fetch)
    exec > >(tee evidence/fetch-rust.log) 2>&1
    fetch(){
      curl --proto '=https' --proto-redir '=https' --retry 4 -fsSL "$1" -o "$2"
      echo "$3  $2" | sha256sum --strict -c
    }
    fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP/x86_64-unknown-linux-gnu/rustup-init" rustup-init "$RUSTUP_SHA256"
    fetch "https://static.rust-lang.org/dist/${RUST#nightly-}/channel-rust-nightly.toml" rust.toml "$RUST_MANIFEST_SHA256"
    chmod 555 rustup-init
    ./rustup-init -y --no-modify-path --default-toolchain none
    rustup set auto-self-update disable
    rustup toolchain install "$RUST" --profile minimal --no-self-update
    "$repo/toolchain/sdk/rust.sh" "$work" fetch
    ;;
  inspect|cli)
    exec > >(tee evidence/inspect.log) 2>&1
    [[ $CARGO_NET_OFFLINE == true ]]
    if [[ $1 == cli ]]; then
      # The CLI repeatedly hashes and audits complete action inventories.
      # Keep debug assertions and checked arithmetic on the operator host.
      export CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0
      echo "dev opt-level=2 debug=0 debug-assertions=true overflow-checks=true"
    fi
    cd "$repo/tools/proven"
    rustc -vV
    cargo -V
    sha256sum "$(rustup which rustc)" "$(rustup which cargo)" Cargo.lock
    cargo tree --locked --offline
    cargo build --locked --offline --bin proven-inspect --bin proven-audit
    if [[ $1 == cli ]]; then
      cargo build --locked --offline --bin proven
      cargo test --locked --offline --bin proven
    fi
    cargo test --locked --offline --lib --no-run --message-format=json > "$work/evidence/engine-build.jsonl"
    cd "$work"
    driver=$(jq -ser '[.[] | select(.reason=="compiler-artifact" and .target.kind==["lib"] and .target.name=="proven" and .executable!=null) | .executable] | if length==1 then .[0] else error("ambiguous test driver") end' evidence/engine-build.jsonl)
    install -m 0500 "$driver" engine-tests
    sha256sum rust-build/debug/{proven-inspect,proven-audit} engine-tests > evidence/inspect.sha256
    if [[ $1 == cli ]]; then
      sha256sum rust-build/debug/proven >>evidence/inspect.sha256
    fi
    ;;
  *) exit 2 ;;
esac
