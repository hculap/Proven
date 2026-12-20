#!/bin/bash
# Exercise Rust-to-Rattle acceptance on operator-defined cases with no ambient credentials.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && -z ${GH_TOKEN-} && $CARGO_NET_OFFLINE == true ]]
umask 077
exec > >(tee evidence/controller.log) 2>&1
"$repo/toolchain/host.sh" >evidence/guest.host
python3 -IB "$repo/toolchain/m0/preflight.py" >evidence/permissions.json
export PROVEN_CHECKER_ELF="$work/checker/program" PROVEN_CHECKER_BINDING="$work/checker/binding.json"
export PROVEN_CHECKER_TRACE="$work/evidence/trace"
export RUSTUP_TOOLCHAIN=$RUST CARGO_TARGET_DIR=$work/rust-build CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
pin="$repo/toolchain/cycle/acceptance.lock.json"
get_pin(){ python3 -IB -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$pin" "$1"; }
PROVEN_CHECKER_BINDING_SHA256=$(get_pin bindingSha256)
export PROVEN_CHECKER_BINDING_SHA256
printf '%s  %s\n' "$(get_pin programSha256)" "$PROVEN_CHECKER_ELF" "$PROVEN_CHECKER_BINDING_SHA256" "$PROVEN_CHECKER_BINDING" > evidence/checker.sha256
sha256sum --strict -c evidence/checker.sha256
mkdir -m 700 "$PROVEN_CHECKER_TRACE"
(
  cd "$repo/tools/proven"
  rustc -vV
  cargo -V
  sha256sum "$(rustup which rustc)" "$(rustup which cargo)" Cargo.lock
  cargo test --offline --locked --lib checker:: -- --test-threads=2
  cargo test --offline --locked --lib checker::tests::verified_controller -- --ignored --exact --nocapture
)
run_id=$(cat evidence/run-id)
python3 -IB "$repo/tests/decision/protocol.py" run --run-id "$run_id" --binary "$PROVEN_CHECKER_ELF" \
  --sha256 "$(get_pin programSha256)" --out "$work/evidence/decision"
python3 -IB "$repo/tests/decision/protocol.py" replay --run-id "$run_id" \
  --sha256 "$(get_pin programSha256)" --out "$work/evidence/decision"
sha256sum --strict -c evidence/checker.sha256
(cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
