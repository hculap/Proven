#!/bin/bash
# Controlled dependency preparation only. No project programs or compiler run here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/pins.env"
work=$(realpath "$1")
cd "$work"
test ! -e upstream
test ! -e home
mkdir home
mkdir -p evidence home/bin
exec > >(tee evidence/fetch.log) 2>&1
export HOME=$work/home PATH="$work/home/bin:$work/home/.cargo/bin:/usr/bin:/bin:/usr/sbin"
"$here/host.sh" | tee evidence/machine.txt
get() {
  local url=$1 file=$2 sum=$3
  curl -fsSL --retry 4 --proto '=https' --proto-redir '=https' "$url" -o "$file"
  echo "$sum  $file" | sha256sum --check --strict
}
git init --quiet upstream
git -C upstream remote add origin "$RATTLE_REPOSITORY"
git -C upstream fetch --no-tags --depth=1 origin "$RATTLE_REV"
git -C upstream checkout --detach "$RATTLE_REV"
[[ $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
[[ -z $(git -C upstream status --porcelain) ]]
(cd upstream && sha256sum -c "$here/upstream.sha256")
git -C upstream ls-files -s | awk '$1=="120000" {n++} END {print "symlinks",n; exit n!=1281}'
test -z "$(find upstream -xtype l -print -quit)"
get "https://static.rust-lang.org/rustup/archive/$RUSTUP/x86_64-unknown-linux-gnu/rustup-init" rustup-init "$RUSTUP_SHA256"
get "https://static.rust-lang.org/dist/${RUST#nightly-}/channel-rust-nightly.toml" rust.toml "$RUST_MANIFEST_SHA256"
get "https://github.com/bazelbuild/bazelisk/releases/download/v$BAZELISK/bazelisk-linux-amd64" home/bin/bazel "$BAZELISK_SHA256"
chmod 755 rustup-init home/bin/bazel
./rustup-init -y --no-modify-path --default-toolchain none
rustup set auto-self-update disable
rustup toolchain install "$RUST" --profile minimal --component rustfmt,clippy --no-self-update
(
  cd upstream/antt
  rustup target add "$MUSL"
  rustup --version
  rustc -vV
  cargo -V
  cargo fetch --locked
  sha256sum "$(rustup which rustc)" "$(rustup which cargo)"
)
(cd upstream/rattle && BAZELISK_VERIFY_SHA256="$BAZEL_SHA256" bazel --version)
find home/.cache/bazelisk -type f -name bazel -exec sha256sum {} + | tee evidence/bazel.sha256
grep -q "^$BAZEL_SHA256 " evidence/bazel.sha256
find home/.cargo/registry/cache -name '*.crate' -print0 | sort -z | xargs -0 sha256sum > evidence/crates.sha256
git -C upstream diff --exit-code HEAD
cp "$here"/{upstream.sha256,pins.env} evidence/
