#!/bin/bash
# Isolated dependency experiment before distributing any compiler.
set -euo pipefail
here=$(realpath "$(dirname "$0")")
work=$PWD
evidence=$work/evidence/sdk
sdk=$work/relocated
mkdir "$evidence"
"$here/stage-toolchain.sh" "$work" "$work/staged" > "$evidence/stage.log"
mv "$work/staged" "$sdk"
python3 -IB "$here/components.py" "$sdk/lib" "$evidence/components"
chmod -R a-w "$sdk"
measure="$work/rust-build/release/examples/measure"
"$measure" inventory "$sdk" "$evidence/relocated.json" | tee "$evidence/relocated.sha256"
export HOME=$work/empty-home
export PATH=/usr/bin:/bin
mkdir "$HOME" "$work/isolated-app"
cd "$work/isolated-app"
cp -R "$work/external"/{.bazelrc,.bazelversion,MODULE.bazel.lock,BUILD.bazel,src} .
sed 's|path = "../upstream/rattle"|path = "../relocated/lib/upstream/rattle"|' "$work/external/MODULE.bazel" > MODULE.bazel
grep -F 'path = "../relocated/lib/upstream/rattle"' MODULE.bazel
sha256sum .bazelrc .bazelversion MODULE.bazel* BUILD.bazel src/main.rt > "$evidence/module.sha256"
test -z "$(find "$HOME" -mindepth 1 -print -quit)"
bz=("$sdk/bin/bazel" --nosystem_rc --nohome_rc --batch)
"${bz[@]}" help build --long > "$evidence/build-flags.log"
"${bz[@]}" license > "$evidence/bazel-license.txt"
(
  cd "$sdk/lib/repos/content_addressable/sha256"
  find . -name file -printf '%s %h\n' | sort -nr > "$evidence/repositories.txt"
)
mkdir "$work/essential"
for name in bash sh env awk cat chmod cmp cp cut dirname echo find grep head id ls mkdir mv pwd readlink realpath rm sed sha256sum sort tail test touch tr uname wc xargs; do
  ln -s "/usr/bin/$name" "$work/essential/$name"
done
printf 'int main(void) { return 0; }\n' > "$work/diagnose.c"
(
  export PATH="$sdk/bin:$work/essential"
  cpp "$work/diagnose.c" > "$work/diagnose.i"
  cc -c "$work/diagnose.c" -o "$work/diagnose.o"
  ar rcs "$work/diagnose.a" "$work/diagnose.o"
  nm "$work/diagnose.a" | grep -w main
  objdump -h "$work/diagnose.o"
  ld -r "$work/diagnose.o" -o "$work/linked.o"
  strip --strip-debug "$work/linked.o"
) | tee "$evidence/cc-toolchain.log"
readelf -h "$work/diagnose.o" | tee "$evidence/cc-object.txt"
grep -q 'Advanced Micro Devices X86-64' "$evidence/cc-object.txt"
grep -q 'REL (Relocatable file)' "$evidence/cc-object.txt"
PATH="$sdk/bin:$work/essential" "${bz[@]}" aquery --repo_env=CC="$sdk/bin/cc" --define checked=off --lockfile_mode=error \
  --repository_cache="$sdk/lib/repos" --repo_contents_cache="$HOME/repos" --repository_disable_download \
  --include_commandline --include_param_files --output=jsonproto 'deps(//:program)' \
  > "$evidence/actions.json" 2> "$evidence/analysis.log" || { tail -100 "$evidence/analysis.log"; exit 6; }
sha256sum -c "$evidence/module.sha256"
python3 -IB - "$here/../.." "$evidence" <<'PY'
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
from toolchain.actions import Plan
plan=Plan(json.loads((Path(sys.argv[2])/"actions.json").read_bytes()),"//:program")
print("cold analysis of the relocated toolchain",plan.sources(Path.cwd()))
PY
(cd "$sdk/lib/repos/content_addressable/sha256" && sha256sum --strict --quiet -c "$here/repositories.sha256")
"$measure" inventory "$sdk" "$work/second.json" | cmp - "$evidence/relocated.sha256"
cmp "$work/second.json" "$evidence/relocated.json"
echo "Offline resolution only, no compiler or application result"
