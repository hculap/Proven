#!/bin/bash
# Linux-only process controls. The fake engine lives on a private tmpfs.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
[[ $EUID -ne 0 && $# == 4 && ( $4 == debug || $4 == release ) ]]
test "$(awk '/^Groups:/{print NF-1 ":" $2}' /proc/self/status)" = "1:$(id -g)"
suite=$(dirname "$(realpath -e -- "$0")")
crate=$(realpath -e -- "$suite/../../../tools/proven")
source=$crate/src/engine/peer
tools=$(realpath -e -- "$1")
registry=$(realpath -e -- "$2")
work=$(realpath -m -- "$3")
[[ -x $tools/bin/rustc && -d $registry/cache && -d $registry/index && ! -e $work && ! -L $work ]]
mkdir -m 700 -- "$work" "$work/cargo" "$work/build"
mkdir -m 700 -- "$work/cargo/registry"
cp -R -- "$registry"/{cache,index} "$work/cargo/registry/"
ulimit -c 0 -f 524288 -t 225 -v 4100000
exec timeout --kill-after=5 260 nice -n 16 bwrap --unshare-all --new-session --die-with-parent --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --proc /proc --dev /dev \
    --ro-bind /etc/alternatives /etc/alternatives --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
    --tmpfs /tmp --tmpfs /work --tmpfs /sdk --ro-bind "$tools" /rust --ro-bind "$suite" /test \
    --ro-bind "$source/lanes" /input/lanes --ro-bind "$source/lanes.rs" /input/lanes.rs \
    --ro-bind "$crate/Cargo.toml" /input/Cargo.toml --ro-bind "$crate/Cargo.lock" /input/Cargo.lock \
    --bind "$work/cargo" /cargo --bind "$work/build" /build --setenv HOME /tmp --setenv CARGO_HOME /cargo \
    --setenv CARGO_BUILD_JOBS 2 --setenv CARGO_NET_OFFLINE true --setenv CARGO_TARGET_DIR /build \
    --setenv CARGO_PROFILE_DEV_DEBUG 0 --setenv CARGO_INCREMENTAL 0 --setenv LANG C.UTF-8 --setenv TZ UTC \
    --setenv PATH /rust/bin:/usr/bin:/bin --chdir /tmp /bin/bash -euo pipefail -c '
mkdir -p src/engine/peer
cp -R /input/lanes{,.rs} src/engine/peer/
cp /input/Cargo.lock .
sed "/^\[\[example\]\]/,\$d" /input/Cargo.toml >Cargo.toml
printf "\npub(crate) mod lab;\n" >>src/engine/peer/lanes.rs
cat /test/guard_helper.rs >>src/engine/peer/lanes/boundary.rs
cp /test/lab.rs src/engine/peer/lanes/
cat >src/main.rs <<EOF
#![forbid(unsafe_code)]
#![feature(linux_pidfd, process_setsid)]
mod engine { pub mod peer { pub mod lanes; } }
fn main() -> std::io::Result<()> { engine::peer::lanes::lab::run() }
EOF
mkdir -p /sdk/lib/{worker/upstream,upstream/rattle/build} /work/actions/lanes
chmod 0755 /sdk/lib/worker /sdk/lib/worker/upstream
printf "pristine fixture only\n" >/sdk/lib/upstream/rattle/build/rattle
chmod 0555 /sdk/lib/upstream/rattle/build/rattle
rustc --edition 2024 -C strip=symbols /test/helper.rs -o /sdk/lib/worker/engine
chmod 0555 /sdk/lib/worker/engine
if [[ $1 == release ]]; then cargo build --release --frozen; else cargo build --frozen; fi
exec setsid --wait /build/"$1"/proven
' witness "$4"
