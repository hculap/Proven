#!/bin/bash
# Host code is built only by an operator, with the locked Rust dependencies.
set -euo pipefail
here=$(realpath "$(dirname "$0")")
repo=$(realpath "$here/../..")
source "$repo/toolchain/pins.env"
work=$(realpath "$1")
export HOME=$work/home RUSTUP_TOOLCHAIN=$RUST
export PATH="$HOME/.cargo/bin:/usr/bin:/bin"
export CARGO_TARGET_DIR=$work/rust-build CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
cd "$repo/tools/proven"
case "$2" in
  fetch)
    cargo fetch --locked
    ;;
  measure)
    export CARGO_NET_OFFLINE=true
    folder=$work/evidence/rust
    mkdir "$folder"
    sha256sum Cargo.toml Cargo.lock > "$folder/inputs.sha256"
    (
      cc --version
      sha256sum "$(cc -print-file-name=liblto_plugin.so)"
      rustc -vV
      cargo -V
      sha256sum "$(rustup which rustc)" "$(rustup which cargo)"
      cargo tree --locked --offline
    ) > "$folder/versions.log"
    python3 -IB "$here/cargo_notices.py" "$HOME/.cargo" "$folder/notices"
    (
      cargo test --offline --locked --all-targets
      cargo clippy --locked --offline --all-targets -- -D warnings
      cargo build --release --locked --offline --example measure
    ) 2>&1 | tee "$folder/tests.log"
    sha256sum "$CARGO_TARGET_DIR/release/examples/measure" > "$folder/measurement-tool.sha256"
    sha256sum --strict -c "$folder/inputs.sha256"
    ;;
  *) exit 2 ;;
esac
