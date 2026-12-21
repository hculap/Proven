#!/bin/bash -p
# One clean hosted namespace per suite. No release, grant or installation authority.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
if ((EUID != 0)); then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && ( $# == 6 || $# == 7 ) ]]
    sdk=$1 controls=$2 data=$3 output=$4 suite=$5 pin=$6
    [[ $# == 6 || ( $7 == resident-watcher && $suite =~ ^(domain|endpoint)$ ) ]]
    [[ $suite =~ ^(endpoint|domain|prove|build|background|all)$ && $pin =~ ^[0-9a-f]{64}$ ]]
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
    if [[ $suite == all ]]; then
        rc=0
        for trial in endpoint domain prove build background; do
            mkdir -m700 "$data/$trial" "$data/$trial/tmp" "$output/$trial"
            /bin/bash -p "$here/guest.sh" "$sdk" "$controls" "$data/$trial" "$output/$trial" "$trial" "$pin" || { code=$?; if ((code > rc)); then rc=$code; fi; }
        done
        exit "$rc"
    fi
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$here/guest.sh" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && ( $# == 9 || $# == 10 ) && $1 == --inside && $2 != 0 && $3 != 0 ]]
uid=$2 gid=$3 sdk=$4 controls=$5 data=$6 output=$7 suite=$8 pin=$9
[[ $# == 9 || ( ${10} == resident-watcher && $suite =~ ^(domain|endpoint)$ ) ]]
umask 022
ip link set lo up
root=/mnt
mount -t tmpfs -o size=160m,nosuid,nodev,mode=0755 tmpfs "$root"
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
mount -t tmpfs -o size=128m,nosuid,nodev,mode=1777 tmpfs "$root/dev/shm"
cp /etc/ld.so.cache "$root/etc/"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
printf 'hosts: files\npasswd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
printf 'root:x:0:0:root:/root:/bin/sh\ntester:x:%d:%d:tester:/work/guest/home:/bin/sh\n' "$uid" "$gid" > "$root/etc/passwd"
printf 'root:x:0:\ntester:x:%d:\n' "$gid" > "$root/etc/group"
for name in bash sh env awk cat chmod cmp cp cut date dirname echo find flock grep head id kill ln ls \
    mkdir mktemp mv nproc od pgrep ps pwd readlink realpath rm sed sha256sum sleep sort stat tail test \
    timeout touch tr uname wc whoami xargs; do
    install -m755 "/usr/bin/$name" "$root/usr/bin/$name"
done
py=/operator/python/bin/python3.12
install -m755 /usr/bin/python3.12 "$root$py"
bind_ro /usr/lib/python3.12 /operator/python/lib/python3.12
mkdir -p "$root/operator/tools"
install -m444 "$here/../probes.py" "$root/operator/tools/"
for module in capture cases jobs subjects; do
    install -m444 "$here/../developer/$module.py" "$root/operator/tools/"
done
for module in fixtures limits observe scenarios run domain; do
    install -m444 "$here/$module.py" "$root/operator/tools/"
done
if [[ $# == 9 ]]; then bind_ro "$sdk" /sdk; fi
bind_ro "$controls" /operator/controls
mount --bind "$data" "$root/work"
mount --bind "$data/tmp" "$root/tmp"
mount --bind "$output" "$root/result"
if [[ $# == 10 ]]; then
    exec /usr/bin/setpriv --no-new-privs /usr/bin/python3 -IBS \
        "$here/../../../toolchain/iteration/appliance/enter.py" \
        "$uid" "$gid" "$sdk" "$suite" "$pin"
fi
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" "$py" -IBS /operator/tools/run.py "$suite" "$pin"
