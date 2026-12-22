#!/bin/bash
set -euo pipefail
umask 077
ulimit -S -t 185 -v 2400000 -f 65536 -c 0
test "$#" = 5
reader=$(cd "$(dirname "$0")" && pwd -P)
exec /usr/bin/timeout --kill-after=4 240 /usr/bin/nice -n 15 /usr/bin/bwrap --unshare-all --new-session --die-with-parent --clearenv --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8 \
    --setenv GIT_DIR /git --setenv GIT_NO_LAZY_FETCH 1 --setenv GIT_ALLOW_PROTOCOL "" --setenv GIT_CONFIG_NOSYSTEM 1 --setenv GIT_CONFIG_GLOBAL /dev/null \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --dev /dev --dir /git --dir /git/refs \
    --ro-bind "$1/HEAD" /git/HEAD \
    --ro-bind "$1/objects" /git/objects \
    --ro-bind "$reader" /review \
    --ro-bind "$3" /native \
    --ro-bind "$4" /domain \
    --ro-bind "$2" /control \
    --ro-bind "$5" /worker-projection.json --tmpfs /tmp --chdir /review \
    /usr/bin/python3 -IBS - <<'PY'
import contextlib
import json
import sys
sys.path.insert(0,"/review")
from check import review
from controls import controls
with contextlib.redirect_stdout(sys.stderr):
    result=review()
    result["refusals"]=controls()
print(json.dumps(result,sort_keys=True,allow_nan=False,indent=2))
PY
