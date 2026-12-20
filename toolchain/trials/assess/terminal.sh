#!/bin/bash -p
# One unprivileged process tree per immutable inspection or frozen HTTP observation.
set -euo pipefail
if ((EUID != 0)); then
    [[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted &&
       $RUNNER_ARCH == X64 && $(uname -m) == x86_64 && $# -ge 9 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$(realpath "$0")" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && $# -ge 12 && $1 == --inside && $2 != 0 && $3 != 0 ]]
umask 022
uid=$2 gid=$3 sdk=$4 operator=$5 app=$6 reference=$7 output=$8 trusted=$9
shift 9
project=$1
shift
[[ $project =~ ^[a-z][a-z0-9_-]{0,63}$ && $app == */"$project" ]]
case "$1" in
    /trusted/adjudicate) [[ $2 == inspect || $2 == compare ]] ;;
    /usr/bin/python3.12)
        [[ $2 == -IBS && ( $3 == /trusted/toolchain/trials/general/observe.py ||
                             $3 == /trusted/toolchain/trials/judge/run.py ) ]]
        ;;
    *) exit 3 ;;
esac
ip link set lo up
root=/mnt
mount -t tmpfs -o size=96m,nosuid,nodev,mode=0755 tmpfs "$root"
mkdir -p "$root"/{usr/bin,usr/lib,dev/shm,tmp,proc,reference,result,etc,work/guest}
bind_ro() {
    local src=$1 dest=$root$2
    [[ -d $src && $src == "$(realpath -e -- "$src")" ]]
    mkdir -p "$dest"
    mount --bind "$src" "$dest"
    mount -o remount,bind,ro,nosuid "$dest"
}
for d in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib/locale/C.utf8 /usr/lib/python3.12 \
         /proc /sys/devices/system/cpu /sys/fs/cgroup; do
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
mount -t tmpfs -o size=256m,noexec,nosuid,nodev,mode=1777 tmpfs "$root/tmp"
cp /etc/ld.so.cache "$root/etc/"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
printf 'hosts: files\npasswd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
printf 'root:x:0:0:root:/root:/bin/sh\ntester:x:%d:%d:tester:/tmp:/bin/sh\n' "$uid" "$gid" > "$root/etc/passwd"
printf 'root:x:0:\ntester:x:%d:\n' "$gid" > "$root/etc/group"
install -m755 /usr/bin/python3.12 "$root/usr/bin/python3.12"
bind_ro "$trusted" /trusted
bind_ro "$sdk" /sdk
bind_ro "$operator" /operator
bind_ro "$app" "/work/guest/$project"
if [[ $reference != - ]]; then
    [[ $reference == */"$project" ]]
    bind_ro "$reference" "/reference/$project"
fi
[[ -d $output && $output == "$(realpath -e -- "$output")" ]]
mount --bind "$output" "$root/result"
mount -o remount,bind,rw,noexec,nodev,nosuid "$root/result"
mount -o remount,ro,nosuid,nodev "$root"
ulimit -c 0 -f 1048576 -n 1024 -t 1500 -u 1024
umask 077
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" "$@"
