#!/bin/bash
# Development aid for a reviewed mathematical module importing std/native.
# Never an application verdict. Requires an AnTT executable from this pin.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/..")
source "$repo/toolchain/pins.env"
bin=${PROVEN_ANTT:-$repo/out/input/antt-local/work/dev/debug/antt}
up=${PROVEN_UPSTREAM:-$repo/out/upstream}
test "$(git -C "$up" rev-parse HEAD)" = "$RATTLE_REV"
if ! [[ -x $bin ]]; then
  echo "Set PROVEN_ANTT to an AnTT developer binary from the pinned source." >&2
  exit 6
fi
crate=
if [[ "$1" == --crate ]]; then
  crate=$2
  [[ $crate =~ ^[A-Za-z][A-Za-z0-9_]*$ ]]
  shift 2
fi
file=$(realpath -e "$1")
shift
stem=$(basename "$file" .antt)
[[ "$stem" =~ ^[A-Za-z][A-Za-z0-9_]*$ && $file == */$stem.antt ]]
scratch=$repo/out/dev-antt
mkdir -p "$scratch"
id=$(printf '%s\n' "$file" | sha256sum | cut -d' ' -f1)
if [[ -n "$crate" ]]; then id="$id-$crate"; fi
mkdir -p "$scratch/$id/cache"
temp=$(mktemp -d "$scratch/project-XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
mkdir "$temp/src"
namespace=Local
area=src
if [[ -n "$crate" ]]; then
  namespace=Rattle
  area="src/$crate/specs"
  mkdir -p "$temp/$area"
  echo "pub mod $crate" > "$temp/src/Lib.antt"
  echo 'pub mod specs' > "$temp/src/$crate/Lib.antt"
  if [[ "$stem" != Generality ]]; then
    cp "$repo/framework/specs/Generality.antt" "$temp/$area/"
    echo 'pub mod Generality' > "$temp/$area/Lib.antt"
  fi
fi
printf '{"name":"%s","mounts":{"std":"/antt/lib","native":"/antt/lib/native","text":"/antt/lib/native-text"},"native-extensions":["nat","char","string"]}\n' "$namespace" > "$temp/antt-project.json"
echo "pub mod $stem" >> "$temp/$area/Lib.antt"
cp "$file" "$temp/$area/"
if [[ -d ${file%.antt} ]]; then cp -R "${file%.antt}" "$temp/$area/"; fi
test -z "$(find "$temp" -type l -print -quit)"
target="$area/$stem.antt"
case "${1:-}" in
  info) set -- info "$target:$2" ;;
  nf|type) set -- "$1" "$target" "${@:2}" ;;
  check) set -- "$@" "$target" ;;
  *) set -- check "$@" "$target" ;;
esac
exec_guard=(systemd-run --user --scope -p MemoryMax=2800M -p CPUQuota=125% --quiet)
"${exec_guard[@]}" nice -n 15 bwrap --die-with-parent --unshare-all --new-session --clearenv \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --proc /proc --dev /dev \
  --tmpfs /tmp --ro-bind "$up/antt" /antt --ro-bind "$bin" /bin-antt \
  --ro-bind "$temp" /local --bind "$scratch/$id/cache" /cache \
  --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv PATH /usr/bin:/bin \
  --setenv ANTT_CACHE_DIR /cache --chdir /local /bin-antt "$@"
