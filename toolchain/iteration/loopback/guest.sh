#!/bin/bash -p
# One clean hosted namespace per suite. No release, grant or installation authority.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
if ((EUID != 0)); then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 &&
       ( $# == 6 || ( $# == 7 && ${7:-} == rust-peer-v1 ) ) ]]
    sdk=$1 controls=$2 data=$3 output=$4 suite=$5 pin=$6
    [[ $suite == endpoint && $pin =~ ^[0-9a-f]{64}$ ]]
    for d in "$sdk" "$controls" "$data" "$output"; do
        [[ -d $d && $d == /* && $d != / && $d != /mnt && $d != /mnt/* && $(realpath -e "$d") == "$d" ]]
        for other in "$sdk" "$controls" "$data" "$output"; do
            [[ $other == "$d" || $other != "$d/"* ]]
        done
    done
    [[ $sdk != "$controls" && $sdk != "$data" && $sdk != "$output" &&
       $controls != "$data" && $controls != "$output" && $data != "$output" ]]
    [[ -d $data/tmp && ! -L $data/tmp && -z $(find "$output" -mindepth 1 -print -quit) &&
       -z $(find "$data" -mindepth 1 ! -path "$data/tmp" -print -quit) ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$here/guest.sh" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && $1 == --inside && $2 != 0 && $3 != 0 &&
   ( $# == 9 || ( $# == 10 && ${10:-} == rust-peer-v1 ) ) ]]
uid=$2 gid=$3 sdk=$4 controls=$5 data=$6 output=$7 suite=$8 pin=$9
[[ $suite == endpoint && $pin =~ ^[0-9a-f]{64}$ ]]
umask 022
ip link set lo up
root=/mnt
space=160m
if [[ $(<"$controls/experiment.txt") == ticket-02 ]]; then space=320m; fi
mount -t tmpfs -o size="$space",nosuid,nodev,mode=0755 tmpfs "$root"
mkdir -p "$root"/{usr/bin,usr/lib,dev/shm,tmp,proc,operator/python/bin,result,etc,work}
bind_ro() {
    local src=$1 dest=$root$2
    [[ -d $src && ! -L $src ]] || exit 6
    mkdir -p "$dest"
    mount --bind "$src" "$dest"
    mount -o remount,bind,ro,nosuid "$dest"
}
for d in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib/locale/C.utf8 /proc /sys/devices/system/cpu /sys/fs/cgroup; do
    bind_ro "$d" "$d"
done
for d in lib lib64 bin; do ln -s "usr/$d" "$root/$d"; done
for file in /dev/null /dev/urandom /dev/random /dev/full /dev/zero /dev/tty; do
    touch "$root$file"
    mount --bind "$file" "$root$file"
done
for pair in fd:self/fd stdin:self/fd/0 stdout:self/fd/1 stderr:self/fd/2; do
    ln -s "/proc/${pair#*:}" "$root/dev/${pair%:*}"
done
shm=128m
if [[ $suite == cost && $(<"$controls/experiment.txt") == 08 ]]; then
    shm=1536m
fi
mount -t tmpfs -o size=$shm,nosuid,nodev,mode=1777 tmpfs "$root/dev/shm"
cp /etc/ld.so.cache "$root/etc/"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
printf 'hosts: files\npasswd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
printf 'root:x:0:0:root:/root:/bin/sh\ntester:x:%d:%d:tester:/work/guest/home:/bin/sh\n' "$uid" "$gid" > "$root/etc/passwd"
printf 'root:x:0:\ntester:x:%d:\n' "$gid" > "$root/etc/group"
for name in bash sh env awk cat chmod cmp cp cut date dirname echo find flock grep head id kill ln ls \
    mkdir mktemp mv nproc od pgrep ps pwd readlink realpath rm sed sha256sum sleep sort stat tail test \
    time timeout touch tr uname wc whoami xargs; do
    install -m755 "/usr/bin/$name" "$root/usr/bin/$name"
done
py=/operator/python/bin/python3.12
install -m755 /usr/bin/python3.12 "$root$py"
bind_ro /usr/lib/python3.12 /operator/python/lib/python3.12
mkdir -p "$root/operator/tools"
install -m444 "$here/../../../tests/sdk/probes.py" "$root/operator/tools/"
install -m444 "$here/../probe.py" "$here/../hostcost.py" "$root/operator/tools/"
install -m444 "$here/run.py" "$here/handoff_observer.py" "$here/chain.py" "$root/operator/tools/"
tail=(loopback-probe sealed-sdk-v1)
if (( $# == 10 )); then
    install -m444 "$here/rust_run.py" "$here/rust_receipts.py" \
        "$here/../../../tests/sdk/developer/subjects.py" "$here/../../../tests/sdk/developer/cases.py" \
        "$root/operator/tools/"
    marker=$(<"$controls/experiment.txt")
    if [[ $marker == commission-library-01 || $marker == commission-restore-01 ]]; then
        install -m444 "$here/commission.py" "$here/commission_profile.py" "$root/operator/tools/"
    fi
    if [[ $marker == commission-restore-01 ]]; then
        install -m444 "$here/restore_run.py" "$here/restore_profile.py" "$root/operator/tools/"
    fi
    if [[ $marker == commission-program-01 ]]; then
        install -m444 "$here/worker_observer.py" "$root/operator/tools/"
    fi
    if [[ $marker == rust-peer-03 || $marker == reload-02 || $marker == commission-program-01 ]]; then
        install -m444 "$here/../graph_wire.py" "$root/operator/tools/"
    fi
    if [[ $marker == admission-peer-01 || $marker == admission-reload-01 ]]; then
        sdk_tests=$here/../../../tests/sdk
        install -m444 "$here/admission_profile.py" "$here/admission_run.py" \
            "$sdk_tests/admission_review.py" "$sdk_tests/developer/"{capture,jobs}.py \
            "$sdk_tests/iteration/"{domain,fixtures,limits,observe,scenarios}.py "$root/operator/tools/"
    fi
    if [[ $marker == reload-01 || $marker == reload-02 || $marker == admission-reload-01 ]]; then
        install -m444 "$here/rust_reload.py" "$root/operator/tools/"
    fi
    tail+=(rust-peer-v1)
else
    install -m444 "$here/peer.py" "$root/operator/tools/"
    if [[ $(<"$controls/experiment.txt") == action-01 ]]; then
        install -m444 "$here/"{pilot,runfiles}.py "$here/../driver/operator/"{actions,roster}.py \
            "$root/operator/tools/"
    elif [[ $(<"$controls/experiment.txt") == ticket-02 ]]; then
        [[ -f $controls/worker && ! -L $controls/worker ]]
        echo "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f  $controls/worker" | sha256sum --strict -c -
        mkdir -m0755 "$root/operator/worker"
        install -m0555 "$controls/worker" "$root/operator/worker/rattle"
        cmp "$root/operator/worker/rattle" "$controls/worker"
        install -m444 "$here/"{pilot,ticket_profile,runfiles}.py "$here/../driver/ticket/operator/"{actions,roster,tickets}.py \
            "$root/operator/tools/"
    fi
fi
bind_ro "$controls" /operator/controls
mount --bind "$data" "$root/work"
mount --bind "$data/tmp" "$root/tmp"
mount --bind "$output" "$root/result"
exec /usr/bin/setpriv --no-new-privs /usr/bin/python3 -IBS \
    "$here/../appliance/enter.py" "$uid" "$gid" "$sdk" "$suite" "$pin" "${tail[@]}"
