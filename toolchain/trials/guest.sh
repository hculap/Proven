#!/bin/bash -p
# Launch only the frozen controller in a new network, mount and PID namespace.
set -euo pipefail
if ((EUID != 0)); then
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
       ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $# == 5 ]]
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
        /usr/bin/unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private \
        /bin/bash -p "$(realpath "$0")" --inside "$(id -u)" "$(id -g)" "$@"
fi
[[ $$ == 1 && $# == 8 && $1 == --inside && $2 != 0 && $3 != 0 ]]
umask 022
uid=$2 gid=$3 sdk=$4 controls=$5 data=$6 output=$7 source_root=$8
for path in "$sdk" "$controls" "$data" "$output" "$source_root" "$data/tmp"; do
    [[ -d $path && $path == "$(realpath -e -- "$path")" ]]
done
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
bind_ro "$sdk" /sdk
bind_ro "$controls" /operator/controls
bind_ro "$source_root" /trusted
mount --bind "$data" "$root/work"
mount --bind "$data/tmp" "$root/tmp"
mount --bind "$output" "$root/result"
phase=(/usr/bin/setpriv --no-new-privs /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid"
       "$root" "$py" -IBS /trusted/toolchain/trials/execute.py)

# Preparation can only run the reviewed issuer and its static inspection.
# On refusal return the original denial without starting a client.
"${phase[@]}" prepare
if [[ -f $output/result.json ]]; then
    [[ ! -e $output/mounts && ! -e $output/handoff.json ]]
    exit 0
fi

# No shell expressions, paths or mount flags come from the handoff. These
# three tokens select fixed directories under /work. All mount operations
# remain in this command's private namespace.
seal_record() {
    local file=$output/$1 dest=$root/result/$1
    [[ -f $file && $file == "$(realpath -e -- "$file")" ]]
    mount --bind "$file" "$dest"
    mount -o remount,bind,ro,nosuid,nodev "$dest"
}
workspace() {
    local dir=$data/$1 dest=$root/work/$1
    [[ -d $dir && $dir == "$(realpath -e -- "$dir")" ]]
    [[ -d $dest && $dest == "$(realpath -e -- "$dest")" ]]
    mount --bind "$dir" "$dest"
    mount -o remount,bind,rw,nosuid,nodev "$dest"
}
for record in message.json handoff.json mounts; do seal_record "$record"; done
[[ $(stat --format=%s "$output/mounts") -le 160 ]]
mapfile -t selection < "$output/mounts"
[[ ${#selection[@]} == 3 ]]
mode=${selection[0]} project=${selection[1]} source=${selection[2]}
[[ $project =~ ^[a-z][a-z0-9_-]{0,63}$ && $project != home && $project != cache ]]
mount -o remount,bind,ro,nosuid,nodev "$root/work"
case "$mode" in
    plain|new) [[ $source == - ]] ;;
    starter|operator|t13|base) [[ $source =~ ^[a-f0-9]{64}$ ]] ;;
    *) exit 6 ;;
esac
if [[ $mode == new ]]; then
    # No application exists yet. The creation command needs the empty parent.
    workspace guest
else
    workspace guest/home
    workspace guest/cache
fi
case "$mode" in
    starter|operator) workspace "guest/$project/out" ;;
    t13) workspace "operator/issued/$source/project/out" ;;
esac
case "$mode" in
    operator|t13|base)
        for record in issue.command.json issue.metrics.json issue.stdout issue.stderr; do
            seal_record "$record"
        done
        if [[ $mode == operator ]]; then
            workspace "operator/issued/$source/private"
        else
            workspace "operator/issued/$source/grant/private"
        fi
        ;;
esac
# Preserve observed denials before any application code. The client
# rechecks the handoff, the actual mounts and the sealed probe evidence.
"${phase[@]}" probe
seal_record isolation.json
exec "${phase[@]}" client
