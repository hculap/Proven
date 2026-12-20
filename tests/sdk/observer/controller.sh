#!/bin/bash
# Trusted operator only. One fresh guest and one inherited task observation.
set -euo pipefail
if [[ $EUID != 0 ]]; then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 ]] || {
        echo 'A dedicated hosted x86-64 runner is required.' >&2
        exit 6
    }
    here=$(realpath "$(dirname "$0")")
    mode=$1
    scratch=$(mktemp -d "$RUNNER_TEMP/proven-observer.XXXXXXXX")
    options=()
    case $mode in
        preflight)
            [[ $# == 2 ]]
            work=$scratch/work
            ;;
        exercise)
            [[ $# == 6 || $# == 7 ]]
            work=$3
            sdk=$(realpath -e "$4")
            plan=$(realpath -e "$5")
            cli=$(realpath -e "$sdk/${7:-bin/proven}")
            [[ -d $sdk && $sdk != / && ! -e $sdk/.git && $cli == "$sdk/"* && -x $cli && -f $plan ]]
            options=("$sdk" "$plan" "$6" "${cli#"$sdk/"}")
            ;;
        standalone)
            [[ $# == 7 ]]
            work=$3
            app=$(realpath -e "$4")
            [[ -f $app && -x $app && $5 =~ ^[0-9a-f]{64}$ && $6 != "$7" ]]
            options=("$app" "$5" "$6" "$7")
            ;;
        *) echo "Use preflight, exercise or standalone. See observer/README.md." >&2; exit 6 ;;
    esac
    output=$(realpath -m "$2")
    work=$(realpath -m "$work")
    [[ "$output/" != "$work/"* && "$work/" != "$output/"* ]]
    if [[ $mode == exercise ]]; then
        [[ "$output/" != "$sdk/"* && "$work/" != "$sdk/"* ]]
    fi
    mkdir -m 700 -- "$output" "$work" "$output/result" "$work/tmp"
    tools=(collect)
    if [[ $mode == preflight ]]; then tools+=(launch); fi
    for tool in "${tools[@]}"; do
        env -i PATH=/usr/bin:/bin /usr/bin/cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror \
            "$here/$tool.c" -o "$scratch/$tool"
    done
    uname -srm > "$output/kernel.txt"
    (cd "$here"; sha256sum ./*.c ./*.sh ./*.py ../{quickstart,probes,audit}.py) > "$output/source.sha256"
    (cd "$scratch"; sha256sum "${tools[@]}") > "$output/build.sha256"
    # No controller credentials enter the guest namespace.
    code=0
    sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash "$here/controller.sh" --inside "$(id -u)" "$(id -g)" "$here" "$scratch" "$output" \
        "$work" "$mode" "${options[@]}" 2>&1 | tee "$output/collector.log" || code=$?
    args=()
    session="$output/result/capture/session.json"
    if [[ $mode == preflight ]]; then
        args+=(--preflight)
        session="$output/result/session.json"
    fi
    assessment=0
    env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB "$here/inspect_exec.py" \
        "${args[@]}" --decoded "$output/events.jsonl" "$output" "$session" "$output/images.json" \
        | tee "$output/observation.json" || assessment=$?
    if [[ $code != 0 ]]; then exit "$code"; fi
    exit "$assessment"
fi

[[ $$ == 1 && $# -ge 8 && $1 == --inside ]]
uid=$2 gid=$3 here=$4 scratch=$5 output=$6 work=$7 mode=$8
shift 8
[[ $uid != 0 && $gid != 0 && $output == /* && $work == /* ]]
ip link set lo up
image=/mnt
mount -t tmpfs -o size=192m,nosuid,nodev,mode=0755 tmpfs "$image"
mkdir -p "$image"/{usr/bin,usr/lib,dev/shm,tmp,proc,operator/python/bin,result,etc,work,tools}
bind_ro() {
    local src=$1 dest=$image$2
    if [[ -d $src ]]; then mkdir -p "$dest"; else touch "$dest"; fi
    mount --bind "$src" "$dest"
    mount -o remount,bind,ro,nosuid "$dest"
}
for dir in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib/locale/C.utf8 /proc /sys/devices/system/cpu /sys/fs/cgroup; do
    bind_ro "$dir" "$dir"
done
for dir in bin lib lib64; do ln -s "usr/$dir" "$image/$dir"; done
for file in /dev/null /dev/urandom /dev/random /dev/full /dev/zero /dev/tty; do
    touch "$image$file"
    mount --bind "$file" "$image$file"
done
ln -s /proc/self/fd "$image/dev/fd"
ln -s /proc/self/fd/0 "$image/dev/stdin"
ln -s /proc/self/fd/1 "$image/dev/stdout"
ln -s /proc/self/fd/2 "$image/dev/stderr"
mount -t tmpfs -o size=128m,nosuid,nodev,mode=1777 tmpfs "$image/dev/shm"
cp /etc/ld.so.cache "$image/etc/"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$image/etc/hosts"
printf 'hosts: files\npasswd: files\ngroup: files\n' > "$image/etc/nsswitch.conf"
printf 'root:x:0:0:root:/root:/bin/sh\ntester:x:%d:%d:tester:/work/guest/home:/bin/sh\n' "$uid" "$gid" > "$image/etc/passwd"
printf 'root:x:0:\ntester:x:%d:\n' "$gid" > "$image/etc/group"
# Minimal ordinary userland, no system compiler, Python, Cargo or Bazel on PATH.
for name in bash sh env awk cat chmod cmp cp cut date dirname echo find flock grep head id kill ln ls \
    mkdir mktemp mv nproc od pgrep ps pwd readlink realpath rm sed sha256sum sleep sort stat tail test \
    timeout touch tr uname wc whoami xargs; do
    install -m755 "/usr/bin/$name" "$image/usr/bin/$name"
done
python=/operator/python/bin/python3.12
install -m755 /usr/bin/python3.12 "$image$python"
bind_ro /usr/lib/python3.12 /operator/python/lib/python3.12
install -m444 "$here/../quickstart.py" "$here/../probes.py" "$image/operator/"
mount --bind "$output/result" "$image/result"
mount --bind "$work" "$image/work"
mount --bind "$work/tmp" "$image/tmp"

run=(/operator/quickstart.py --work /work/guest --out /result/capture)
case $mode in
    preflight)
        install -m755 "$scratch/launch" "$image/tools/launch"
        install -m755 "$image$python" "$image/operator/python/bin/renamed"
        install -m444 "$here/stimulus.py" "$image/operator/"
        printf '#!%s\npass\n' "$python" > "$image/tools/helper"
        chmod 755 "$image/tools/helper"
        target=/tools/launch
        run=(/operator/stimulus.py)
        ;;
    exercise)
        bind_ro "$1" /sdk
        install -m444 "$2" "$image/operator/plan.json"
        target=/sdk/$4
        run+=(--session "$3" exercise --cli "$target" --plan /operator/plan.json)
        ;;
    standalone)
        bind_ro "$1" /application
        target=/application
        run+=(--session "$4" standalone --elf "$target" --sha256 "$2" --source-session "$3")
        ;;
    *) exit 6 ;;
esac
# Measure trusted immutable images as the guest user, outside the subject.
setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs \
    /usr/bin/python3 -IB "$here/catalog.py" "$mode" "$image" "$target" > "$output/images.json"
exec "$scratch/collect" "$image" "$uid" "$gid" "$output" "$python" -IBS "${run[@]}"
