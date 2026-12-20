#!/bin/bash
# Produce stable text for share/locks/rust.txt from the actual build tools.
set -euo pipefail
test "$CARGO_NET_OFFLINE" = true
cc --version
sha256sum "$(cc -print-file-name=liblto_plugin.so)"
rustc -vV
cargo -V
sha256sum "$(rustup which rustc)" "$(rustup which cargo)"
cargo tree --locked --offline
