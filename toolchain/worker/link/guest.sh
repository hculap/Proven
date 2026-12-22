#!/bin/bash
# Engineering control only. Nothing here issues a Rattle verdict or publication.
set -euo pipefail
umask 077
here=$(realpath "$(dirname "$0")")
tc=$(realpath "$here/../..")
source "$tc/pins.env"
work=$(realpath "$tc/../out/build")
evidence=$work/evidence
facade=rattle/compiler/antt-facade
[[ $PWD == "$work" && $HOME == "$work/home" && $CARGO_NET_OFFLINE == true ]]
[[ $(id -u) != 0 && $(uname -m) == x86_64 && $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
[[ ! -v GH_TOKEN && ! -v GITHUB_TOKEN && ! -e copy && ! -e target ]]
[[ $(git -C upstream rev-parse HEAD) == "$RATTLE_REV" && $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
[[ -z $(git -C upstream status --porcelain --untracked-files=all) ]]
(cd upstream && sha256sum --strict --quiet -c "$tc/upstream.sha256")
echo 'c19540296b3ea8a0d328033ada1a76f5ea017eee7e17a2126ea2ba6fbec5720d  evidence/musl-crates.sha256' | sha256sum --strict -c -
sha256sum --strict --quiet -c evidence/musl-{rust,crates,toolchain}.sha256
mkdir -p copy/rattle/compiler target evidence/interfaces
cp -a upstream/antt copy/
cp -a "upstream/$facade" copy/rattle/compiler/
tree() (
  cd copy
  find antt "$facade" -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --
)
tree > evidence/pristine.sha256
(cd upstream && sha256sum --check --quiet --strict ../evidence/pristine.sha256)
cd "copy/$facade"
cat > Cargo.toml <<'CRATE'
[package]
name="antt-facade"
version="0.0.0"
edition="2024"
publish=false
[dependencies]
antt-elab={path="../../../antt/crates/antt-elab"}
antt-meter={path="../../../antt/crates/antt-meter"}
antt-native={path="../../../antt/crates/antt-native"}
antt-process-sys={path="../../../antt/crates/antt-process-sys"}
antt-terms={path="../../../antt/crates/antt-terms"}
antt-text={path="../../../antt/crates/antt-text"}
CRATE
cp "$here/prefix.rs" tests/prefix.rs
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/target CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_OPT_LEVEL=1 CARGO_PROFILE_DEV_DEBUG=0
# Preserve the two LLVM exclusions required by rattle/bazel/rust.bzl.
export RUSTFLAGS='-Cllvm-args=-opt-disable=ipsccp,argpromotion -Cllvm-args=-opt-bisect-verbose=false'
rustc -vV
cargo -V
cp "$work/upstream/antt/Cargo.lock" Cargo.lock
cargo tree --offline -p antt-facade >"$evidence/tree.txt"
cp Cargo.toml Cargo.lock "$evidence/"
sha256sum --strict -c - <<'LOCK'
24363f5a0399139ea7655d3c74709bbdd8db2dd8d8078deec3926dc88e307da1  Cargo.toml
f1c2682ae46386952fd0be5120ea784175a7103a78b39f86190bf4869525ed6a  Cargo.lock
0218589134111a6527e9fea1708dc634d4ed5158887c20d10c8309245ecffd7a  tests/linking.rs
LOCK
# First execute the original anti-mixing checks with no custom harness.
cargo test --locked --offline -j2 --test linking -- --exact --test-threads=1 \
  a_shared_library_has_to_come_from_elsewhere rejects_a_shared_library_of_another_build \
  the_link_needs_every_record rejects_two_states_of_an_opaque_definition an_interface_has_each_module_once \
  2>&1 | tee "$evidence/original.log"
grep -Fq 'test result: ok. 5 passed; 0 failed' "$evidence/original.log"
mkdir "$work/cases"
# A fresh process with local, initially empty caches. Save the original interface records.
TMPDIR="$work/cases" ANTT_CACHE_DEBUG=1 cargo test --locked --offline -j2 --test prefix \
  -- --exact fresh_final_step --test-threads=1 --nocapture 2>&1 | tee "$evidence/controls.log"
grep -Fq 'test result: ok. 1 passed; 0 failed' "$evidence/controls.log"
cd "$work"
for id in sdk-A sdk-B first again new; do
  cp "cases/case-$id.interface" evidence/interfaces/
done
cmp evidence/interfaces/case-{first,again}.interface
cmp "copy/$facade/tests/prefix.rs" "$here/prefix.rs"
(cd copy && sha256sum --check --quiet --strict ../evidence/pristine.sha256)
[[ -z $(git -C upstream status --porcelain --untracked-files=all) ]]
sha256sum --strict --quiet -c evidence/musl-{rust,crates,toolchain}.sha256
echo 'synthetic-only releaseCredit=false' > evidence/observed
