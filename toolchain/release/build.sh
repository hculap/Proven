#!/bin/bash -p
# One fresh checkout on a dedicated hosted worker. The import step alone has a read token.
set -euo pipefail
[[ $GITHUB_WORKSPACE == "$PWD" && $# == 1 && ( $GITHUB_JOB == build || $GITHUB_JOB == repeat ) ]]
work=$PWD/out/build
case $1 in
    start)
        [[ $(git rev-parse HEAD) == "$GITHUB_SHA" && -z $(git status --porcelain) && ! -e $work ]]
        toolchain/swap.sh
        mkdir -p "$work/evidence"
        git ls-files -z | xargs -0 sha256sum >"$work/evidence/proven.sha256"
        printf '%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$ImageOS" "$ImageVersion" >"$work/evidence/runner.txt"
        printf '%s\n' "$GITHUB_REF" >"$work/evidence/ref"
        echo "gh-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" >"$work/evidence/run-id"
        ;;
    import)
        python3 -IB toolchain/artifacts.py fetch toolchain/compiler.lock.json out/incoming
        python3 -IB toolchain/m0/library.py fetch toolchain/library.lock.json out/stdlib
        python3 -IB toolchain/cycle/fetch_checker.py "$work/checker"
        ;;
    assemble)
        [[ -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && -z ${ACTIONS_ID_TOKEN_REQUEST_TOKEN-} ]]
        anchor=$PWD/out/anchor
        echo "$ANCHOR  $anchor/anchor.json" | sha256sum --strict -c
        sequence=$(jq -er '.sequence' "$anchor/policy.json")
        [[ $sequence =~ ^[1-9][0-9]*$ ]]
        (
            cd "$work"
            env -i PATH=/usr/bin:/bin:/usr/sbin "$GITHUB_WORKSPACE/toolchain/cycle/prepare.sh"
            env -i PATH=/usr/bin:/bin "$GITHUB_WORKSPACE/toolchain/cycle/rust.sh" fetch
            env -i PATH=/usr/bin:/bin:/usr/sbin "$GITHUB_WORKSPACE/toolchain/distribution/fetch.sh"
            launcher=$GITHUB_WORKSPACE/toolchain/guest.sh
            "$launcher" "$GITHUB_WORKSPACE/toolchain/cycle/work.sh" warm
            "$launcher" /usr/bin/python3 -IB "$GITHUB_WORKSPACE/toolchain/cli/share.py"
            "$launcher" "$GITHUB_WORKSPACE/toolchain/distribution/build.sh" release "$sequence"
        )
        python3 -IB toolchain/release/products.py --anchor "$anchor" --anchor-sha256 "$ANCHOR" \
            --out "$PWD/out/transfer" stage
        ;;
    evidence)
        mkdir -p "$work/evidence"
        cd "$work"
        changed=0
        git -C "$GITHUB_WORKSPACE" diff --exit-code --stat HEAD >evidence/controller-status.log || changed=$?
        df -B1 . > evidence/end-space.log
        find evidence -type f -print0 | sort -z | xargs -0r sha256sum >checksums.txt
        tar --zstd -cf distribution.tar.zst evidence checksums.txt
        sha256sum distribution.tar.zst
        exit "$changed"
        ;;
    *) exit 2 ;;
esac
