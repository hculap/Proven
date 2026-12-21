#!/bin/bash
# Run even on a failed exercise. Select only closed evidence and the two
# measured cache locations, never the download area, browser or Rust homes.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(dirname "$(realpath "$0")")
cd out
[[ $PWD == "$(realpath .)" && ! -L build && ! -L developer-pilot ]]
printf '%s\n' 'engineering-only' 'signed=false' 'releaseCredit=false' > pilot-scope.txt
df -B1 . >> pilot-scope.txt

evidence() {
    local path
    printf 'pilot-scope.txt\0'
    for path in build/evidence developer-pilot/evidence; do
        if [[ -d $path ]]; then
            find -P "$path" -type f -print0
        fi
    done
}

complete() {
    evidence
    if [[ -d developer-pilot/original/evidence ]]; then
        [[ ! -L developer-pilot/original ]]
        find -P developer-pilot/original/evidence -type f -print0
    fi
    # Single suite and "all" differ by an intermediate suite directory.
    # Do not follow workspace links, retain the final measured runfiles and
    # theorem caches for comparison with the per-command snapshots.
    if [[ -d developer-pilot/state ]]; then
        find -P developer-pilot/state -regextype posix-extended -type f \
            -regex 'developer-pilot/state(/(checks|dev|background|strict))?/(guest/my-api|controller/development|guest/cache/proven/[^/]+/development)/.+' \
            -print0
        python3 -IBS "$here/closed.py" developer-pilot/state
    fi
}

archive() {
    local stem=$1
    [[ ! -e $stem.tar.zst && ! -e $stem.sha256 ]]
    sort -zu > "$stem.members"
    xargs -0 -r sha256sum -- < "$stem.members" > "$stem.sha256"
    printf '%s.sha256\0' "$stem" >> "$stem.members"
    tar --hard-dereference --zstd --no-recursion -cf "$stem.tar.zst" --null -T "$stem.members"
    sha256sum "$stem.tar.zst" "$stem.sha256"
}

# Keep grants and original bytes in the full capture. A separate small
# artifact lets the operator retrieve failures before unpacking all runs.
evidence | grep -zvE '^developer-pilot/evidence/(controls/|sdk\.lock\.json$)' | archive pilot-quick
complete | archive pilot
