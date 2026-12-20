#!/bin/bash -p
# The measurement guest is separate from tests/sdk/observer and cannot attest process purposes.
set -euo pipefail
if ((EUID != 0)); then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $# == 5 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$(realpath "$0")" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && $# == 8 && $1 == --inside && $2 != 0 && $3 != 0 ]]
uid=$2 gid=$3 sdk=$4 controls=$5 data=$6 output=$7 custom=$8
here=$(dirname "$0")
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
install -m444 "$here/../../tests/sdk/probes.py" "$here/common.py" "$here/timing.py" "$root/operator/tools/"
bind_ro "$sdk" /sdk
bind_ro "$controls" /operator/controls
if [[ $custom != - ]]; then bind_ro "$custom" /operator/bundle; fi
mount --bind "$data" "$root/work"
mount --bind "$data/tmp" "$root/tmp"
mount --bind "$output" "$root/result"
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" "$py" -IBS /operator/tools/timing.py
