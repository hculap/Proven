#!/bin/bash -p
# Executed by offline.sh after dropping privileges and disabling external networking.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../..")
[[ $EUID -ne 0 && $(/usr/sbin/ip -o link show | cut -d: -f2 | xargs) == lo ]]
mode=$1
shift
case "$mode" in
    signed)
        [[ $# == 4 ]]
        exec /bin/bash -p "$repo/release/install.sh" install "$@"
        ;;
    update)
        exec /usr/bin/python3 -IB "$repo/release/rehearse.py" "$@"
        ;;
    preflight)
        # A controlled extraction of authenticated CI artifacts, without prefix
        # activation or credentials. The public installer cannot trust this format.
        [[ $# == 4 ]]
        source "$repo/release/install.sh"
        manifest=$1
        [[ $(hash_file "$manifest") == "$2" &&
           $(jq -er .format "$manifest") == proven.preflight.v1 &&
           $(jq -er .package "$manifest") == "$3" ]]
        scratch=$4
        mkdir -- "$scratch"
        direct_dir "$scratch"
        host_profile
        archive="$(dirname "$manifest")/$3.tar.zst"
        verify_asset "$(dirname "$manifest")/$3.sbom.json" sbom
        verify_asset "$archive" archive
        archive_layout "$archive" >"$scratch/layout" 2>"$scratch/warnings" || refuse 'unsafe archive'
        [[ ! -s $scratch/warnings &&
           $(hash_file "$scratch/layout") == "$(jq -er .archive.layoutSha256 "$manifest")" &&
           $(wc -l <"$scratch/layout") == "$(jq -er .archive.members "$manifest")" ]] || refuse 'archive layout'
        mkdir "$scratch/sdk"
        tar --zstd --extract --file "$archive" --directory "$scratch/sdk" --keep-old-files \
            --no-same-owner --same-permissions --no-acls --no-xattrs --no-selinux || refuse 'archive extraction'
        verify_tree "$scratch/sdk"
        check_abi "$scratch/sdk/"{bin/proven,bin/bazel,lib/upstream/rattle/build/rattle,share/checker/program}
        echo "Rehearsal package extracted under $scratch/sdk"
        ;;
    *) exit 2 ;;
esac
