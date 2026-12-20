#!/bin/bash -p
# Fetch only to a new untrusted directory. Never execute, source, unpack or
# install anything here. Authenticated checks are the installer's first stage.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C
unset CDPATH
umask 077
if [[ $# != 4 ]]; then
    printf 'Usage: download.sh TAG VERSION SEQUENCE DOWNLOADS\n' >&2
    exit 2
fi
tag=$1 version=$2 sequence=$3 destination=$4
[[ $version =~ ^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$ &&
    $sequence =~ ^[1-9][0-9]*$ && $tag == "sdk-v$version-r$sequence" &&
    $destination == /* && $(realpath -m -- "$destination") == "$destination" &&
    ! -L $destination && ! -e $destination ]] || exit 3
mkdir -m 700 -- "$destination"
stem=proven-$version-r$sequence-x86_64-linux-v3
for suffix in manifest.json sigstore.json sbom.json tar.zst.part01 tar.zst.part02; do
    file="$stem.$suffix"
    # No curlrc, ambient tokens, automatic decompression, executable response
    # or inherited proxy credentials. Report download and installation separately.
    # A reset during a large body (curl 56) also needs a fresh transfer.
    # Retries are bounded and apply only to these unauthenticated GETs.
    env -i HOME="$destination" PATH="$PATH" curl --disable --fail --location --silent --show-error \
        --proto '=https' --proto-redir '=https' --output "$destination/$file" \
        --retry 3 --retry-all-errors --retry-max-time 420 --max-time 600 --max-filesize 2147483647 \
        --write-out "$file %{http_code} %{size_download} %{time_total}\\n" \
        "https://github.com/hculap/Proven/releases/download/$tag/$file"
done
# Parts are transport only. The installer authenticates the manifest
# and hashes the complete archive before parsing a single archive entry.
archive=$destination/$stem.tar.zst
[[ -s $archive.part01 && -s $archive.part02 ]]
(set -C; cat -- "$archive.part01" "$archive.part02" > "$archive")
rm -- "$archive.part01" "$archive.part02"
