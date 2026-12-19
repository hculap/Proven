#!/bin/bash
# Add the accepted compiler and original dependency notices to a fresh staging
# directory. The caller must authenticate the bootstrap handoff first.
set -euo pipefail
export LC_ALL=C
here=$(realpath "$(dirname "$0")")
repo=$(realpath "$here/../..")
source "$repo/toolchain/pins.env"
work=$(realpath "$1")
sdk=$(realpath "$2")
compiler=$(realpath "$3")
cd "$work"
lock=$repo/toolchain/compiler.lock.json
hash=$(jq -er .compilerSha256 "$lock")
[[ $hash =~ ^[0-9a-f]{64}$ && $(jq -er .upstream "$lock") == "$RATTLE_REV" ]]
echo "$hash  $compiler" | sha256sum --strict -c
echo "$BAZEL_SHA256  $sdk/bin/bazel" | sha256sum --strict -c
test ! -e "$sdk/lib/upstream/rattle/build/rattle"
install -Dm555 "$compiler" "$sdk/lib/upstream/rattle/build/rattle"
mkdir -p "$sdk/share/"{notices,locks}
install -m444 "$lock" "$repo/tools/proven/Cargo.lock" "$repo/toolchain/"{pins.env,upstream.sha256,premises.sha256} \
  "$here"/{zig.env,repositories.sha256,auxiliary.json} "$sdk/share/locks/"
install -m444 "$repo"/{LICENSE,NOTICE} "$sdk/"
sha256sum --strict -c evidence/notices.sha256
mkdir "$sdk/share/notices/upstream"
tar -C "$sdk/share/notices/upstream" --strip-components=1 -xzf evidence/notices.tar.gz
cp -R evidence/rust/notices "$sdk/share/notices/rust"
cp -R evidence/sdk/components "$sdk/share/notices/repository"
install -m444 evidence/sdk/bazel-license.txt "$sdk/share/notices/"
install -m444 evidence/rust/versions.log "$sdk/share/locks/rust.txt"
install -m444 "$sdk/lib/zig/LICENSE" "$sdk/share/notices/Zig.LICENSE"
# Original LLVM terms from llvm-tools-nightly-x86_64-unknown-linux-gnu/LICENSE.TXT.
llvm=8d85c1057d742e597985c7d4e6320b015a9139385cff4cbae06ffc0ebe89afee
llvm_file="$sdk/share/notices/repository/notices/$llvm"
echo "$llvm  $llvm_file" | sha256sum --strict -c
install -m444 "$llvm_file" "$sdk/share/notices/LLVM.LICENSE"
python3 -IB - "$repo" "$BAZEL_SHA256" "$RATTLE_REV" <<'PY'
import hashlib, json, sys, tomllib
from pathlib import Path
src=Path(sys.argv[1])
def sha(file):
    return hashlib.sha256((src/file).read_bytes()).hexdigest()
cargo='tools/proven/'
compiler='toolchain/compiler.lock.json'
origin=json.loads((src/compiler).read_bytes())
receipt=dict(
    version=tomllib.loads((src/cargo/'Cargo.toml').read_text())['package']['version'],
    sourceRevision=Path('evidence/runner.txt').read_text().splitlines()[0],
    rattleRevision=sys.argv[3], bootstrapRun=origin['run'],
    bootstrapLockSha256=sha(compiler), compilerSha256=origin['compilerSha256'],
    bazelSha256=sys.argv[2], cargoLockSha256=sha(cargo+'Cargo.lock'))
with Path('evidence/sdk/origin.json').open('x') as out:
    print(json.dumps(receipt,sort_keys=True, indent=2),file=out)
PY
