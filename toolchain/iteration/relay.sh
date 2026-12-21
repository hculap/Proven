#!/bin/bash -p
# Disposable timing control. The coordinator authenticates a fresh, isolated
# producer and every input/output. Never install this as a distribution tool.
set -euo pipefail
compiler=/sdk/lib/upstream/rattle/build/rattle
if [[ $1 == theorem || $1 == verdict ]]; then
    output=
    expect=0
    for word in "$@"; do
        if ((expect)); then
            [[ -z $output && -n $word ]]
            output=$word
            expect=0
        elif [[ $word == --output ]]; then
            expect=1
        fi
    done
    [[ -n $output && $expect == 0 ]]
    if [[ $output == bazel-out/k8-fastbuild/bin/app/* ]]; then
        leaf=${output##*/}
        case $leaf in
            hello.theorem|hello.tests.theorem|hello.verdict) ;;
            *) exit 55 ;;
        esac
        [[ ! -e $output && ! -L $output ]]
        target=$output.cache
        [[ ! -L $target ]]
        /usr/bin/mkdir -p -- "$target"
        [[ -d $target && ! -L $target && -z $(/usr/bin/find "$target" -mindepth 1 -print -quit) ]]
        source=/work/transit/$leaf.cache
        if [[ -d /work/transit ]]; then
            [[ -d $source && ! -L $source && ! -e $source/fault ]]
            /usr/bin/cp -R -- "$source/." "$target/"
            /usr/bin/chmod -R u+rwX -- "$target"
            echo "observation-only: AnTT input $leaf" >&2
        fi
    fi
fi
exec "$compiler" "$@"
