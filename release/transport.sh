#!/bin/bash -p
# Split a measured archive at the byte boundary for GitHub release assets.
# This never signs the payload or interprets a downloaded manifest.
set -euo pipefail
export PATH=/usr/bin:/bin LC_ALL=C
umask 077
[[ $# == 3 && -f $1 && ! -L $1 && $2 =~ ^[0-9a-f]{64}$ && ! -e $3 && ! -L $3 ]]
[[ $(sha256sum < "$1" | cut -d' ' -f1) == "$2" ]]
target=$3
mkdir -m 0700 -- "$target"
name=$(basename -- "$1")
[[ $name =~ ^proven-[0-9a-zA-Z.+_-]+\.tar\.zst$ ]]
split --numeric-suffixes=1 --suffix-length=2 --number=2 -- "$1" "$target/$name.part"
for part in "$target/$name".part0{1,2}; do
    [[ -s $part && $(stat -c%s "$part") -lt 2147483648 ]]
    sha256sum -- "$part"
done
[[ $(cat -- "$target/$name".part0{1,2} | sha256sum | cut -d' ' -f1) == "$2" ]]
