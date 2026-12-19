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
for suffix in manifest.json sigstore.json sbom.json tar.zst; do
    file="$stem.$suffix"
    # No curlrc, ambient tokens, automatic decompression, executable response
    # or inherited proxy credentials. Report download and installation separately.
    env -i HOME="$destination" PATH="$PATH" curl --disable --fail --location --silent --show-error \
        --proto '=https' --proto-redir '=https' --output "$destination/$file" \
        --write-out "$file %{http_code} %{size_download} %{time_total}\\n" \
        "https://github.com/hculap/Proven/releases/download/$tag/$file"
done
