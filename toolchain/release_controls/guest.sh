#!/bin/bash -p
# One ephemeral mount + network + PID namespace. Only the result and checker store are writable.
set -euo pipefail
repo=/home/runner/work/Proven/Proven
work=$repo/out/build
if ((EUID != 0)); then
    [[ $# == 2 && $1 =~ ^[0-9a-f]{64}$ && $2 =~ ^(opening|missing|swapped|lost|restored)$ && $PWD == "$work" && $GITHUB_ACTIONS == true &&
       $RUNNER_ENVIRONMENT == github-hosted && $RUNNER_ARCH == X64 &&
       $GITHUB_REPOSITORY == hculap/Proven && $GITHUB_REF == refs/heads/ci/proven-release-controls &&
       $GITHUB_WORKSPACE == "$repo" && $(uname -m) == x86_64 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/timeout --kill-after=20s 9000s \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$repo/toolchain/release_controls/guest.sh" --inside "$(id -u)" "$(id -g)" "$1" "$2"
fi
[[ $$ == 1 && $# == 5 && $5 =~ ^(opening|missing|swapped|lost|restored)$ && $1 == --inside && $2 =~ ^[1-9][0-9]*$ && $3 =~ ^[1-9][0-9]*$ ]]
uid=$2 gid=$3 pin=$4 phase=$5
umask 022
[[ $pin =~ ^[0-9a-f]{64}$ && $(dpkg-query -W -f='${db:Status-Status} ${Architecture}' python3.12-minimal) == 'installed amd64' ]]
/lib64/ld-linux-x86-64.so.2 --help | grep -F 'x86-64-v3 (supported, searched)' >/dev/null
grep -qw avx2 /proc/cpuinfo
root=/mnt
ip link set lo up
mount -t tmpfs -o size=48m,nosuid,nodev,mode=0755 tmpfs "$root"
mkdir -p "$root"/{usr/bin,usr/lib,dev,etc,proc}
mount_dir() {
    local src=$1 dest=$root$2
    [[ -d $src && $src == "$(realpath -e -- "$src")" ]]
    mkdir -p "$dest"
    mount --bind "$src" "$dest"
    mount -o remount,bind,nosuid,nodev,"$3" "$dest"
}
for dir in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib/locale/C.utf8 /usr/lib/python3.12; do
    mount_dir "$dir" "$dir" ro
done
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
for dev in null urandom random zero; do
    touch "$root/dev/$dev"
    mount --bind "/dev/$dev" "$root/dev/$dev"
done
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
cp /etc/ld.so.cache "$root/etc/"
install -m755 /usr/bin/python3.12 "$root/usr/bin/python3.12"
install -m444 "$repo/toolchain/adjudication/invoke.py" "$root/invoke.py"
install -m444 "$repo/toolchain/release_controls/observe.py" "$root/observe.py"
install -m444 "$repo/tests/decision/loss.py" "$root/loss.py"
mount_dir "$work/test-programs/$phase" /operator ro
mount_dir "$work/sealed" /sealed ro,noexec
mount_dir "$work/result" /result rw,noexec
mount -o remount,ro,nosuid,nodev "$root"
ulimit -c 0 -u 512 -n 1024
umask 077
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" /usr/bin/python3.12 -IBS /observe.py "$pin" "$phase"
