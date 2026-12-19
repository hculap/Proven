#!/bin/bash
# A private, measured execution image on a disposable GitHub runner.
# No VM-wide mount, persistent OS edit, inherited token or shared home.
set -euo pipefail
if [[ $EUID != 0 ]]; then
  [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $RUNNER_ARCH == X64 ]]
  repo=$(realpath "$GITHUB_WORKSPACE")
  work=$repo/out/build
  test "$PWD" = "$work"
  [[ -d home && ! -L home && ! -L $repo/out && ! -L $work ]]
  mkdir -p tmp
  exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin \
    /usr/bin/unshare --mount --pid --fork --mount-proc --net --propagation private \
    "$repo/toolchain/guest.sh" "$(id -u)" "$(id -g)" "$repo" "$@"
fi
uid=$1 gid=$2 repo=$3
shift 3
[[ "$repo" == /home/runner/work/Proven/Proven && $uid != 0 && $gid != 0 ]]
work=$repo/out/build
[[ "$PWD" == "$work" ]]
ip link set lo up
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs /mnt
image=/mnt
# Only read mountpoints created by this script in the new tmpfs.
bind_ro() {
  local src=$1
  if [[ -d $src ]]; then
    mkdir -p "$image$src"
  else
    mkdir -p "$image${src%/*}"
    touch "$image$src"
  fi
  mount --bind "$src" "$image$src"
  mount -o remount,bind,ro,nosuid "$image$src"
}
for dir in bin sbin lib lib64; do ln -s "usr/$dir" "$image/$dir"; done
for dir in /usr/{bin,sbin,lib64,include,libexec/gcc} /usr/lib/{gcc,git-core,x86_64-linux-gnu,python3.12,locale,os-release} \
    /usr/share/{git-core,zoneinfo,terminfo} /sys/devices/system/cpu /sys/fs/cgroup /proc; do
  bind_ro "$dir"
done
mkdir -p "$image"/{etc,tmp,run,dev,root}
bind_ro /etc/alternatives
for conf in ld.so.cache nsswitch.conf protocols services; do
  cp "/etc/$conf" "$image/etc/"
done
ln -s ../usr/lib/os-release "$image/etc/os-release"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$image/etc/hosts"
awk -F: -v u="$uid" '$3==u || $3==0' /etc/passwd > "$image/etc/passwd"
awk -F: -v g="$gid" '$3==g || $3==0' /etc/group > "$image/etc/group"
for dev in null zero random urandom full tty; do
  touch "$image/dev/$dev"
  mount --bind "/dev/$dev" "$image/dev/$dev"
done
ln -s /proc/self/fd "$image/dev/fd"
ln -s /proc/self/fd/0 "$image/dev/stdin"
ln -s /proc/self/fd/1 "$image/dev/stdout"
ln -s /proc/self/fd/2 "$image/dev/stderr"
mkdir "$image/dev/shm"
mount -t tmpfs -o size=128m,nosuid,nodev,mode=1777 tmpfs "$image/dev/shm"
bind_ro "$repo"
mount --bind "$work" "$image$work"
mount --bind "$work/tmp" "$image/tmp"
chmod 1777 "$image/tmp"
exec chroot "$image" /usr/bin/setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs \
  /usr/bin/env -i HOME="$work/home" PATH="$work/home/bin:$work/home/.cargo/bin:/usr/bin:/usr/sbin:/bin" \
    LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC CARGO_NET_OFFLINE=true \
    /bin/bash -euc 'cd "$1"; shift; exec "$@"' guest "$work" "$@"
