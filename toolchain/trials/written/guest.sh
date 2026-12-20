#!/bin/bash -p
# One private, short-lived, read-only Python root per assignment.
set -euo pipefail
if ((EUID != 0)); then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $# == 4 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C.UTF-8 \
        /usr/bin/timeout --kill-after=5s 90s \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$(realpath "$0")" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && $# == 7 && $1 == --inside && $2 != 0 && $3 != 0 ]]
trap 'printf "guest-failure-line=%d\n" "$LINENO" >&2' ERR
uid=$2 gid=$3 area=$4 pin=$5 trial=$6 py=$7
[[ $pin =~ ^[0-9a-f]{64}$ && $trial =~ ^[0-9a-f]{32}$ && $py =~ ^[0-9a-f]{64}$ ]]
for path in "$area" "$area"/{root,root/{sdk,trusted,operator,tmp,dev,proc,result},result}; do
    [[ -d $path && $path == "$(realpath -e -- "$path")" && $(stat -c %u "$path") == "$uid" ]]
done
root=$area/root
# Verify the distribution executable once more inside the private namespace.
[[ $(dpkg-query -W -f='${db:Status-Status} ${Architecture}' python3.12-minimal) == 'installed amd64' ]]
/lib64/ld-linux-x86-64.so.2 --help | grep -F 'x86-64-v3 (supported, searched)' >/dev/null
grep -qw avx2 /proc/cpuinfo
cmp /usr/bin/python3.12 "$root/usr/bin/python3.12"
printf '%s  %s\n' "$py" "$root/usr/bin/python3.12" | sha256sum --strict --quiet -c -
ip link set lo up
mount --bind "$root" "$root"
mount -o remount,bind,ro,nosuid,nodev "$root"
for dir in sdk trusted operator; do
    mount --bind "$root/$dir" "$root/$dir"
    mount -o remount,bind,ro,nosuid,nodev,noexec "$root/$dir"
done
mount --bind /dev/null "$root/dev/null"
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
mount -t tmpfs -o size=8m,mode=0700,uid="$uid",gid="$gid",nodev,nosuid,noexec tmpfs "$root/tmp"
mount --bind "$area/result" "$root/result"
mount -o remount,bind,rw,nosuid,nodev,noexec "$root/result"
ulimit -c 0 -f 2048 -t 45 -v 1048576 -u 256 -n 128
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" /usr/bin/python3.12 -IBS /trusted/toolchain/trials/judge/run.py \
    --config /operator/judge.json --config-sha256 "$pin" --run-id "$trial" --output /result/judge
