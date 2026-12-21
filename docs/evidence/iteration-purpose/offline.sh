#!/bin/bash
# Arguments are the subject folder, reviewed upstream Rattle directory, Bazel data,
# independently supplied enrollment, expected enrollment SHA-256, and mode.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
if [[ $# != 6 || ! $5 =~ ^[0-9a-f]{64}$ || ( $6 != review && $6 != test ) ]]; then
    printf '%s\n' 'Usage: bash offline.sh SUBJECT RATTLE BAZEL_DATA ENROLLMENT SHA256 review|test' >&2
    exit 2
fi
root=$1
observer=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
ulimit -S -t 480 -v 1572864 -f 65536 -n 128 -c 0
sandbox=(--unshare-all --new-session --die-with-parent --clearenv --cap-drop ALL
         --setenv PATH /usr/bin:/bin --setenv LC_ALL C.UTF-8
         --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --dev /dev)
if [[ -d /usr/lib64 ]]; then
    sandbox+=(--symlink usr/lib64 /lib64)
fi
for part in installed installed.zip installed.tar.zst run.json jobs.json artifacts.json \
            purpose-review/index/purpose-index.json controller; do
    [[ -e "$root/$part" && ! -L "$root/$part" ]] || exit 2
    sandbox+=(--ro-bind "$root/$part" "/subject/$part")
done
if [[ -d "$root/controller/.git" ]]; then
    sandbox+=(--tmpfs /subject/controller/.git)
elif [[ -e "$root/controller/.git" ]]; then
    sandbox+=(--ro-bind /dev/null /subject/controller/.git)
fi
for file in diagnostic.py records.py origin.py ancestry.py roster.py trial.py launcher.py commands.py controls.py; do
    sandbox+=(--ro-bind "$observer/$file" "/review/$file")
done
for part in cli/src/arguments.rt cli/rattle/src/main.rt cli/rattle/src/proofs.rt \
            proving/prover/src/theorem.rt proving/prover/src/theorem/checking.rt; do
    sandbox+=(--ro-bind "$2/compiler/$part" "/compiler/$part")
done
sandbox+=(--ro-bind "$2/bazel" /rules --ro-bind "$3" /bazel.data --ro-bind "$4" /enrollment.json
          --chdir /review)
exec /usr/bin/timeout --kill-after=4 900 /usr/bin/nice -n 12 \
  /usr/bin/bwrap "${sandbox[@]}" /usr/bin/python3 -IBS /review/diagnostic.py "$5" "$6" </dev/null
