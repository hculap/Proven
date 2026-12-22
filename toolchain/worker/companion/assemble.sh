#!/bin/bash
# Called only through the dedicated networkless guest.
set -euo pipefail
umask 022
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && $EUID -ne 0 && $CARGO_NET_OFFLINE == true ]]
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
[[ -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && -z ${PROVEN_SDK_DIGEST-} ]]
[[ $(git -C "$repo" rev-parse HEAD) == "$(head -n1 evidence/runner.txt)" ]]
git -C "$repo" diff --exit-code HEAD
(cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
echo "$RUST_MANIFEST_SHA256  rust.toml" | sha256sum --strict -c
echo "$RUSTUP_SHA256  rustup-init" | sha256sum --strict -c
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR="$work/distribution/rust-build"
export CARGO_BUILD_JOBS=3 CARGO_INCREMENTAL=0
python3 -IBS "$repo/toolchain/image.py"
exec python3 -IBS "$here/assembly.py" assemble "$@"
