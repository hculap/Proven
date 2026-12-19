#!/bin/bash
# Independent bootstrap on a second set of disposable machines. Parallelize
# the reference's pure MIR batches via its documented WORK resume interface.
set -euo pipefail
stage=$1
here=$(realpath "$(dirname "$0")")
source "$here/pins.env"
work=$PWD
evidence=$work/evidence
dest=$work/handoff
incoming=$work/incoming
mkdir "$dest"
"$here/host.sh" > "$evidence/$stage.host"
[[ $(ip -o link show | cut -d: -f2 | xargs) == lo ]]
ss -lntup
cd upstream
test "$(git rev-parse HEAD)" = "$RATTLE_REV"
test "$(git rev-parse HEAD^{tree})" = "$RATTLE_TREE"
sha256sum --strict -c "$here/upstream.sha256"
git diff --exit-code HEAD
cd rattle
test ! -e build/rattle
export JOBS=4 JOB_MEMORY=3 ANTT_CACHE_DIR=$PWD/build/stage1/antt-cache
export PATH=$PWD/build/cargo/release:$PATH LC_ALL=C
export WORK=$PWD/build/stage1/bootstrap.work SKIPPED=$PWD/bootstrap/skipped UNCOMPILED=$PWD/bootstrap/uncompiled
base=build/stage1/bootstrap
reference=reference/stage0/stage0.sh
generated() {
  sha256sum build/cargo/release/antt build/compiler/*/*/src/lib.rt \
      build/compiler/backend/abi/tables/listings/src/lib.rt > "$evidence/generated.sha256"
}
# The command text for every split is itself archived.
script() {
  local name=$1 text=$2
  shift 2
  echo "$name $(date -u --iso-8601=seconds)"
  printf '%s\n' "$text" > "$evidence/$name.sh"
  bash -n "$evidence/$name.sh"
  bash -c "$text" "$@"
}
prepare() {
  script prepare "$(head -n 34 bootstrap.sh)" ./bootstrap.sh
  generated
}
restore() {
  tar --zstd --keep-old-files -xf "$incoming/$1/checkpoint.tar.zst"
  generated
  cmp "$evidence/generated.sha256" build/generated.sha256
  test ! -e "$ANTT_CACHE_DIR"
}
case "$stage" in
  first)
    prepare
    # Use the pinned production manifest constructor. Stop just before the
    # reference dispatches its line-oriented list to 'each translate'.
    script manifest "$(sed -n '17,21p' bootstrap.sh; sed -n '133,137p;142p' bootstrap/steps.sh; echo 'compile_with_antt build/stage1/bootstrap')" ./bootstrap.sh
    test -s "$base.crates"
    cp "$base.crates" "$evidence/"
    test "$(sed -n '170p' "$reference")" = 'done | each translate'
    script names "$(head -n 169 "$reference"; echo 'done > mir.calls')" "$reference" --unproved "$base.crates" "$base"
    cp "$WORK/mir.calls" "$WORK/proof.log" "$evidence/"
    test -s "$WORK/mir.calls"
    cp "$evidence/generated.sha256" build/
    tar --zstd -cf "$dest/checkpoint.tar.zst" build/generated.sha256 build/cargo/release/antt build/compiler "$base.crates" "$base.work"
    ;;
  mir[0-3])
    restore first
    shard=${stage#mir}
    awk -v shard="$shard" '(NR-1)%4==shard' "$WORK/mir.calls" > "$WORK/part"
    cp "$WORK/part" "$evidence/"
    # Keep upstream step/evaluate and the retry with fewer workers unchanged.
    script translate "$(sed -n '1,35p;40,70p;145,149p' "$reference"; echo 'each translate < part')" "$reference" --unproved "$base.crates" "$base"
    (
      cd "$WORK"
      awk '{print "Mir"$1}' part > list
      test -s list
      xargs -a list sha256sum > digest
      cp digest "$evidence/"
      tar --zstd -cf "$dest/checkpoint.tar.zst" -T list
    )
    ;;
  resume)
    restore first
    # Only completed values travel back. No AnTT cache or generated proof
    # module is supplied by a worker. The original stage regenerates modules.
    (
      cd "$WORK"
      for i in 0 1 2 3; do
        part="$incoming/mir$i/checkpoint.tar.zst"
        awk -v shard="$i" '(NR-1)%4==shard {print "Mir"$1}' mir.calls > "expected$i"
        tar --zstd -tf "$part" | cmp "expected$i" -
        tar --zstd --keep-old-files -xf "$part"
        xargs -a "expected$i" sha256sum > "$evidence/mir$i.sha256"
      done
      test "$(wc -l < mir.calls)" -eq "$(find . -maxdepth 1 -name 'Mir[0-9]*' -type f | wc -l)"
    )
    # Run the entire checked-in stage, including the backend proof, every
    # translate invocation, skipped/uncompiled lists, survey and assembly.
    script reference "$(sed -n '17,21p;28p;36,42p' bootstrap.sh)" ./bootstrap.sh
    cp "$WORK"/{proof.log,skipped,uncompiled,target.log} "$evidence/"
    sha256sum "$base" | tee "$evidence/stage1.sha256"
    tar --zstd -cf "$dest/checkpoint.tar.zst" build/generated.sha256 build/stage1/bootstrap
    ;;
  stage2)
    prepare
    tar --zstd --keep-old-files -xf "$incoming/resume/checkpoint.tar.zst"
    cmp "$evidence/generated.sha256" build/generated.sha256
    sha256sum "$base" | tee "$evidence/stage1.sha256"
    script self-host "$(sed -n '17,21p;28p;44,47p' bootstrap.sh)" ./bootstrap.sh
    cp build/cargo/antt/Cargo.lock "$evidence/antt.Cargo.lock"
    cp build/cargo/image/Cargo.lock "$evidence/image.Cargo.lock"
    sha256sum build/stage2/rattle "build/cargo/$MUSL/release/image" | tee "$evidence/stage2.sha256"
    tar --zstd -cf "$dest/checkpoint.tar.zst" build/generated.sha256 build/cargo/release/antt build/compiler build/stage2/rattle "build/cargo/$MUSL/release/image"
    ;;
  finish)
    restore stage2
    mkdir -p build/stage{3..5}
    sha256sum build/stage2/rattle "build/cargo/$MUSL/release/image" | tee "$evidence/stage2.sha256"
    script optimize "$(sed -n '17,21p;28p;49,62p' bootstrap.sh)" ./bootstrap.sh
    cmp build/stage4/rattle build/stage5/rattle
    cmp build/stage5/rattle build/rattle
    sha256sum build/stage{4,5}/rattle build/rattle | tee "$evidence/compiler.sha256"
    tar -C build -cf "$dest/handoff.tar" ./rattle
    ;;
  *) exit 2 ;;
esac
git diff --exit-code HEAD
sha256sum -c --strict "$evidence/generated.sha256"
df -B1 .
