#!/bin/bash
# Engineering driver only. Use the same reviewed toolchain and crate roster
# as the installed SDK. Never compile in the network-enabled fetch phase.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && $(id -u) != 0 ]]
export HOME="$work/home" PATH="$work/home/.cargo/bin:/usr/bin:/usr/sbin:/bin"
export RUSTUP_TOOLCHAIN="$RUST"
case "$1" in
  fetch)
    mkdir home evidence
    "$repo/toolchain/cycle/rust.sh" fetch
    rustup target add "$MUSL" --toolchain "$RUST"
    ;;
  build)
    [[ $(uname -m) == x86_64 && $CARGO_NET_OFFLINE == true ]]
    [[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
    echo "$RUST_MANIFEST_SHA256  rust.toml" | sha256sum --strict -c -
    echo "$RUSTUP_SHA256  rustup-init" | sha256sum --strict -c -
    echo "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469  $here/pilot.json" | sha256sum --strict -c -
    echo "6be12f728fa529459d7e59f607baf52994521265b594dbad2dac104a441291a6  $here/ticket/pilot.json" | sha256sum --strict -c -
    case "$(<"$here/../rehearse.txt")" in
      action-0[1234]) name=proven-action-driver ;;
      ticket-0[234]) name=proven-ticket-driver ;;
      *) exit 2 ;;
    esac
    cmp "$repo/tools/proven/Cargo.lock" "$here/action/Cargo.lock"
    export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR="$work/pilot"
    export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
    cd "$here/action"
    {
      rustc -vV
      cargo -V
      sha256sum "$(rustup which rustc)" "$(rustup which cargo)"
      cargo tree --locked --offline --target "$MUSL"
    } > "$work/evidence/versions.log"
    sha256sum Cargo.toml Cargo.lock src/* ticket/* >"$work/evidence/inputs.sha256"
    cargo test --offline --locked --all-targets -- --test-threads=1
    cargo build --locked --offline --release --target "$MUSL" --bin "$name"
    bin="$CARGO_TARGET_DIR/$MUSL/release/$name"
    readelf -h -l -d "$bin" >"$work/evidence/elf.log"
    grep -q 'X86-64' "$work/evidence/elf.log"
    if grep -Eq 'INTERP|NEEDED' "$work/evidence/elf.log"; then exit 6; fi
    sha256sum --strict -c "$work/evidence/inputs.sha256"
    install -m 0444 "$bin" "$work/pilot-driver"
    sha256sum <"$work/pilot-driver" | cut -c1-64 >"$work/evidence/driver.sha256"
    ;;
  *) exit 2 ;;
esac
