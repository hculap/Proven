#!/bin/bash
# Called only by toolchain/guest.sh. Never compile or fetch in an operator session.
set -euo pipefail
umask 077
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
[[ $PWD == "$repo/out/build" && $EUID -ne 0 && $CARGO_NET_OFFLINE == true ]]
[[ -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && -z ${PROVEN_SDK_DIGEST-} ]]
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
export GIT_OPTIONAL_LOCKS=0
[[ $(git -C "$repo" rev-parse HEAD) == "$(head -n1 evidence/runner.txt)" ]]
[[ ! -e distribution/rust-build && ! -L distribution/rust-build ]]
echo "$RUST_MANIFEST_SHA256  rust.toml" | sha256sum --strict -c
echo "$RUSTUP_SHA256  rustup-init" | sha256sum --strict -c
git -C "$repo" diff --exit-code HEAD
(cd "$repo" && sha256sum --strict --quiet -c out/build/evidence/proven.sha256)
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR="$PWD/distribution/rust-build"
export CARGO_BUILD_JOBS=3 CARGO_INCREMENTAL=0
exec python3 -IBS "$repo/toolchain/developer/pilot.py" compile
