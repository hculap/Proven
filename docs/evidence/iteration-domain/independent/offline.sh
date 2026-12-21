#!/bin/bash
# Archive bytes are only data, mounted read-only. Expose no derived replay input.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Use bash offline.sh REPOSITORY RUN_DIRECTORY' >&2
    exit 2
fi
src=$(cd -- "$1" && pwd -P)
base=$(cd -- "$2" && pwd -P)
shift 2
ulimit -t 480 -v 1572864 -f 65536 -n 128 -c 0
files=(run.json jobs.json artifacts.json 157035280896.log 157035281550.log 157035281643.log)
for k in baseline edited repair; do
    files+=("iteration-domain-$k" "iteration-domain-$k.zip" "iteration-domain-$k.tar.zst")
done
options=()
for f in "${files[@]}"; do
    options+=(--ro-bind "$base/$f" "/records/$f")
done
exec /usr/bin/timeout --kill-after=4 1100 /usr/bin/nice -n 12 /usr/bin/bwrap \
 --unshare-all --new-session --die-with-parent --clearenv \
 --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8 \
 --setenv GIT_DIR /git --setenv GIT_NO_LAZY_FETCH 1 --setenv GIT_ALLOW_PROTOCOL '' \
 --setenv GIT_CONFIG_NOSYSTEM 1 --setenv GIT_CONFIG_GLOBAL /dev/null \
 --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --dev /dev \
 --dir /git --dir /git/refs --ro-bind "$src/.git/HEAD" /git/HEAD --ro-bind "$src/.git/objects" /git/objects \
 --dir /records --ro-bind "$base/controller" /records/controller --tmpfs /records/controller/.git \
 "${options[@]}" --ro-bind "$here" /review --chdir /review \
 /usr/bin/python3 -IBS -c 'import sys; sys.path.append("/review"); import audit; audit.main()' "$@"

