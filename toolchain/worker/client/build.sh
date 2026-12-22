#!/bin/bash
# Unsigned client build. Packaging and commissioning require external pins.
set -euo pipefail
umask 077
here=$(realpath "$(dirname "$0")")
repo=$(realpath "$here/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && $(id -u) != 0 ]]
[[ $(<"$here/version.txt") == client-01 ]]
export HOME="$work/home" PATH="$work/home/.cargo/bin:/usr/bin:/usr/sbin:/bin"
export RUSTUP_TOOLCHAIN="$RUST"
case "$1" in
  fetch)
    "$repo/toolchain/cycle/rust.sh" fetch
    rustup target add "$MUSL" --toolchain "$RUST"
    ;;
  build)
    [[ $(uname -m) == x86_64 && $CARGO_NET_OFFLINE == true ]]
    [[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
    echo "$RUST_MANIFEST_SHA256  rust.toml" | sha256sum --strict -c -
    echo "$RUSTUP_SHA256  rustup-init" | sha256sum --strict -c -
    export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR="$work/client"
    export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
    cd "$repo/tools/proven"
    {
      rustc -vV
      cargo -V
      sha256sum "$(rustup which rustc)" "$(rustup which cargo)"
      cargo tree --locked --offline --target "$MUSL"
    } > "$work/evidence/versions.log"
    cargo test --offline --locked --lib engine::peer::dispatch::tests:: -- --test-threads=1
    cargo build --locked --offline --release --target "$MUSL" --example compiler-client
    bin="$CARGO_TARGET_DIR/$MUSL/release/examples/compiler-client"
    readelf -h -l -d "$bin" >"$work/evidence/elf.log"
    grep -q 'X86-64' "$work/evidence/elf.log"
    if grep -Eq 'INTERP|NEEDED' "$work/evidence/elf.log"; then exit 6; fi
    cd "$work"
    install -m 0555 "$bin" compiler-client
    sha256sum compiler-client >evidence/client.sha256
    set +e
    ./compiler-client theorem --crate-name no_approval 2>evidence/refusal.log
    code=$?
    set -e
    [[ $code == 125 ]]
    grep -q '^Proven compiler dispatch refused:' evidence/refusal.log
    ;;
  *) exit 2 ;;
esac
