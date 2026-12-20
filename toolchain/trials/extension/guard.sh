#!/bin/bash -p
# The compiler, host adapter, operator source and dependencies are the
# same before and after each offline verification or validation command.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/../../..")
source "$repo/toolchain/pins.env"
work=$PWD
[[ $work == "$repo/out/build" && $CARGO_NET_OFFLINE == true &&
   $# == 2 && $1 =~ ^(stage|build|complete)$ && $2 =~ ^[0-9a-f]{32}$ ]]
verify() {
    [[ $(git -C upstream rev-parse HEAD) == "$RATTLE_REV" ]]
    [[ $(git -C upstream rev-parse HEAD^{tree}) == "$RATTLE_TREE" ]]
    git -C upstream diff --exit-code HEAD
    (cd "$repo" && sha256sum --strict --quiet -c "$work/evidence/proven.sha256")
    (cd external && sha256sum --strict --quiet -c "$work/evidence/external.sha256")
    sha256sum --strict -c evidence/bazel.sha256
    echo "$BAZELISK_SHA256  home/bin/bazel" | sha256sum --strict -c
    echo "$(jq -er .compilerSha256 evidence/compiler.lock.json)  upstream/rattle/build/rattle" | sha256sum --strict -c
    if [[ $1 != stage ]]; then
        sha256sum --strict -c evidence/inspect.sha256
        sha256sum --strict -c evidence/extension-build.sha256
    fi
}
verify "$1"
/usr/bin/python3.12 -IBS "$repo/toolchain/trials/extension/guest.py" "$1" --trial "$2"
verify "$1"
