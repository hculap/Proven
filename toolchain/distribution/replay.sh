#!/bin/bash -p
# Offline inverse test of a just-built archive. No installer trust decisions,
# signature verification, prefix activation or SDK subprocesses occur here.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
source "$repo/release/install.sh"
[[ $PWD == "$repo/out/build" && $# == 3 && $EUID -ne 0 ]]
manifest=$1
[[ $(hash_file "$manifest") == "$2" ]]
scratch=$PWD/distribution/replay
mkdir -- "$scratch"
direct_dir "$scratch"
[[ $(jq -er .package "$manifest") == "$3" ]]
archive=$PWD/distribution/assets/$3.tar.zst
bill=$PWD/distribution/assets/$3.sbom.json
host_profile
verify_asset "$bill" sbom
verify_asset "$archive" archive
archive_layout "$archive" >"$scratch/layout" 2>"$scratch/warnings" || refuse 'unsafe archive'
[[ ! -s $scratch/warnings && $(hash_file "$scratch/layout") == "$(jq -er .archive.layoutSha256 "$manifest")" &&
   $(wc -l <"$scratch/layout") == "$(jq -er .archive.members "$manifest")" ]] || refuse 'archive layout'
mkdir -- "$scratch/sdk"
tar --zstd --extract --file "$archive" --directory "$scratch/sdk" --keep-old-files \
    --no-same-owner --same-permissions --no-acls --no-xattrs --no-selinux || refuse 'archive extraction'
verify_tree "$scratch/sdk"
check_abi "$scratch/sdk/"{bin/proven,bin/bazel,lib/upstream/rattle/build/rattle,share/checker/program}
sha256sum -- "$manifest" "$bill" "$archive" "$scratch/"{layout,checksums} \
    "$scratch/sdk/"{sdk.lock.json,bin/proven,bin/bazel,lib/upstream/rattle/build/rattle,share/checker/program}
echo 'Unsigned archive replay completed in isolation'
