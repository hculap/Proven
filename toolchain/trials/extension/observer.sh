#!/bin/bash -p
# The socket and process namespace contains only approved read-only inputs,
# a fresh /tmp and the separately writable result directory.
set -euo pipefail
repo=/home/runner/work/Proven/Proven
work=$repo/out/build
evidence=$work/evidence/extension
terminal=$evidence/terminal
if ((EUID != 0)); then
    [[ $# == 0 && $PWD == "$work" && $GITHUB_ACTIONS == true &&
       $RUNNER_ENVIRONMENT == github-hosted && $RUNNER_ARCH == X64 &&
       $GITHUB_REPOSITORY == hculap/Proven && $GITHUB_REF == refs/heads/ci/proven-extension &&
       $GITHUB_WORKSPACE == "$repo" && $(uname -m) == x86_64 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$repo/toolchain/trials/extension/observer.sh" --inside "$(id -u)" "$(id -g)"
fi
[[ $$ == 1 && $# == 3 && $1 == --inside && $2 =~ ^[1-9][0-9]*$ && $3 =~ ^[1-9][0-9]*$ ]]
uid=$2 gid=$3
umask 022
# Read from the trusted launcher before mounting. Nothing can use the SDK,
# contact a participant, or edit the archive in this image.
launch=$evidence/launch.json
[[ -f $launch && $(realpath -e "$launch") == "$launch" ]]
snapshot=$(jq -er .snapshot "$launch")
run=$(jq -er .runId "$launch")
pin=$(jq -er .requestSha256 "$launch")
[[ $snapshot =~ ^[0-9a-f]{64}$ && $pin =~ ^[0-9a-f]{64}$ && $run =~ ^p-[0-9a-f]{32}$ ]]
echo "$pin  $terminal/operator/judge.json" | sha256sum --status --strict -c
project=/work/operator/issued/$snapshot/project
app=$repo/out/extension-input/state/operator/issued/$snapshot/project
elf=$project/out/$run/bin/inventory
root=/mnt
ip link set lo up
mount -t tmpfs -o size=96m,nosuid,nodev,mode=0755 tmpfs "$root"
mkdir -p "$root"/{usr/bin,usr/lib,dev/shm,tmp,proc,result,etc}
bind_ro() {
    local src=$1 dest=$root$2
    [[ -d $src && $src == "$(realpath -e -- "$src")" ]]
    mkdir -p "$dest"
    mount --bind "$src" "$dest"
    mount -o remount,bind,ro,nosuid,nodev "$dest"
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
ln -s /proc/self/fd "$root/dev/fd"
ln -s /proc/self/fd/0 "$root/dev/stdin"
ln -s /proc/self/fd/1 "$root/dev/stdout"
ln -s /proc/self/fd/2 "$root/dev/stderr"
mount -t tmpfs -o size=128m,nosuid,nodev,mode=1777 tmpfs "$root/dev/shm"
mount -t tmpfs -o size=256m,noexec,nosuid,nodev,mode=1777 tmpfs "$root/tmp"
cp /etc/ld.so.cache "$root/etc/"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
printf 'hosts: files\npasswd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
printf 'root:x:0:0:root:/root:/bin/sh\ntester:x:%d:%d:tester:/tmp:/bin/sh\n' "$uid" "$gid" > "$root/etc/passwd"
printf 'root:x:0:\ntester:x:%d:\n' "$gid" > "$root/etc/group"
install -m755 /usr/bin/python3.12 "$root/usr/bin/python3.12"
bind_ro "$terminal/trusted" /trusted
bind_ro "$terminal/sdk" /sdk
bind_ro "$terminal/operator" /operator
bind_ro "$app" "$project"
dest=$terminal/output
[[ -d $dest && $dest == "$(realpath -e -- "$dest")" && -z $(ls -A "$dest") ]]
mount --bind "$dest" "$root/result"
mount -o remount,bind,rw,noexec,nodev,nosuid "$root/result"
mount -o remount,ro,nosuid,nodev "$root"
ulimit -c 0 -f 1048576 -n 1024 -t 1500 -u 1024
umask 077
exec /usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
    "$root" /usr/bin/python3.12 -IBS /trusted/toolchain/trials/judge/run.py \
    --config /operator/judge.json --config-sha256 "$pin" \
    --project "$project" --run-id "$run" --elf "$elf" --output /result/judge
