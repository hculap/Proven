#!/bin/bash
# Networked dependency preparation only, after sources.sh, in a fresh hosted out/build.
set -euo pipefail
umask 077
here=$(realpath "$(dirname "$0")/..")
source "$here/pins.env"
[[ $PWD == "$(realpath "$here/../out/build")" ]]
[[ $(id -u) != 0 && $(uname -m) == x86_64 && ! -v GH_TOKEN && ! -v GITHUB_TOKEN ]]
[[ -d evidence && -d home && ! -L home && ! -e home/.cargo && ! -e home/.rustup ]]
export LC_ALL=C HOME=$PWD/home PATH="$PWD/home/.cargo/bin:/usr/bin:/bin:/usr/sbin"
exec > >(tee evidence/musl-fetch.log) 2>&1
[[ $(git -C upstream rev-parse HEAD) == "$RATTLE_REV" && $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
[[ -z $(git -C upstream status --porcelain --untracked-files=all) ]]
(cd upstream && sha256sum --strict --quiet -c "$here/upstream.sha256")
fetch() {
  curl -fsSL --retry 4 --proto '=https' --proto-redir '=https' -o "$2" "$1"
  echo "$3  $2" | sha256sum --check --strict
}
fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP/x86_64-unknown-linux-gnu/rustup-init" rustup-init "$RUSTUP_SHA256"
fetch "https://static.rust-lang.org/dist/${RUST#nightly-}/channel-rust-nightly.toml" rust.toml "$RUST_MANIFEST_SHA256"
chmod 0500 rustup-init
./rustup-init -y --no-modify-path --default-toolchain none
rustup set auto-self-update disable
rustup toolchain install "$RUST" --profile minimal --component rustfmt,clippy --no-self-update
(
  cd upstream/antt
  rustup target add "$MUSL"
  # Original verified bootstrap, 50527820481 stage2/fetch.log.
  {
    echo "7f3a3bcb8d2a2e6c92144ae7fd9ae316977de6d00292019de530e2ccfebeb547  $(rustup which rustc)"
    echo "0a7af02087e49355522e9bd5a3a48540cfac287eb30fdd4b5fd5a3f81d4a3031  $(rustup which cargo)"
  } >../../evidence/musl-rust.sha256
  sha256sum --strict -c ../../evidence/musl-rust.sha256
  rustup --version
  rustc -vV
  cargo -V
  cargo fetch --locked
)
find home/.cargo/registry/cache -name '*.crate' -print0 | sort -z | xargs -0 -r sha256sum -- >evidence/musl-crates.sha256
echo "c19540296b3ea8a0d328033ada1a76f5ea017eee7e17a2126ea2ba6fbec5720d  evidence/musl-crates.sha256" | sha256sum --strict -c -
find home/.rustup/toolchains -type f -print0 | sort -z | xargs -0 -r sha256sum -- >evidence/musl-toolchain.sha256
[[ -z $(git -C upstream status --porcelain --untracked-files=all) ]]
