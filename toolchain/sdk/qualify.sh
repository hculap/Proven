#!/bin/bash
# Supplement M0a with a second build using relocated, prebuilt SDK tools.
# This is a dependency experiment. It cannot satisfy the public rehearsal.
set -euo pipefail
export LC_ALL=C
here=$(realpath "$(dirname "$0")")
repo=$(realpath "$here/../..")
work=$PWD
evidence=$work/evidence/sdk
sdk=$work/relocated
measure=$work/rust-build/release/examples/measure
test -s "$evidence/relocated.json"
"$measure" inventory "$sdk" "$work/current.json" | cmp - "$evidence/relocated.sha256"
cmp "$work/current.json" "$evidence/relocated.json"
chmod u+w "$sdk" "$sdk/lib/upstream/rattle"
"$here/parts.sh" "$work" "$sdk" "$repo/out/incoming/rattle"
mv "$sdk" "$work/tools"
sdk=$work/tools
"$measure" seal "$sdk" "$evidence/origin.json" > "$evidence/tools.sha256"
hash=$(cat "$evidence/tools.sha256")
cp "$sdk/sdk.lock.json" "$evidence/"
"$measure" verify "$sdk" "$hash" | tee "$evidence/positive.log"
compiler=$sdk/lib/upstream/rattle/build/rattle
# Substitute a *different* genuine x86-64 ELF at the same path. Do not execute it.
mv "$compiler" "$work/original"
install -m555 "$measure" "$compiler"
if "$measure" verify "$sdk" "$hash" >"$evidence/substitution.log" 2>&1; then
  echo 'Substituted compiler accepted'
  exit 3
fi
grep -F 'SDK input changed at lib/upstream/rattle/build/rattle' "$evidence/substitution.log"
mv "$work/original" "$compiler"
chmod -R a-w "$sdk"
"$measure" verify "$sdk" "$hash" | cmp - "$evidence/positive.log"
mkdir "$work/empty-run" "$work/user"
mkdir -p "$evidence/fixture"
cp -R "$work/external"/{.bazelrc,.bazelversion,MODULE.bazel.lock,BUILD.bazel,src} "$work/empty-run/"
cd "$work/empty-run"
sed 's|path = "../upstream/rattle"|path = "../tools/lib/upstream/rattle"|' "$work/external/MODULE.bazel" > MODULE.bazel
grep -F 'path = "../tools/lib/upstream/rattle"' MODULE.bazel
cat >>.bazelrc <<RC
common --repo_env=CC=$sdk/bin/cc
common --repository_cache=$sdk/lib/repos
common --repo_contents_cache=$work/user/repos
common --repository_disable_download
RC
cp -R .bazelrc .bazelversion MODULE.bazel* BUILD.bazel src "$evidence/fixture/"
test -z "$(find "$work/user" -mindepth 1 -print -quit)"
env -i HOME="$work/user" PATH="$sdk/bin:$work/essential" LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC \
  /usr/bin/python3 -IB - "$repo" "$evidence" "$compiler" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
from toolchain.build import build
from toolchain.invoke import sha
from toolchain.m0.experiment import success, run_binary
folder=Path(sys.argv[2])/"program"
success(build(Path.cwd(), folder, "//:program", sha(Path(sys.argv[3]))))
run_binary(folder)
PY
"$measure" verify "$sdk" "$hash" | cmp - "$evidence/positive.log"
sha256sum "$evidence/program/program" "$evidence/program/program.verdict"
