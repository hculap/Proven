#!/bin/bash
# New network namespace, including the Bazel server and every test child.
set -euo pipefail
uid=$(id -u)
gid=$(id -g)
[[ $uid != 0 && $# -gt 1 ]]
home=$(realpath "$1")
shift
test -d "$home"
exec sudo -n /usr/bin/env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin /usr/bin/unshare --net /bin/bash -euc '
  ip link set lo up
  user=$1 group=$2 home=$3
  shift 3
  exec setpriv --reuid "$user" --regid "$group" --clear-groups --no-new-privs \
    /usr/bin/env -i HOME="$home" PATH="$home/bin:$home/.cargo/bin:/usr/bin:/usr/sbin:/bin" \
      LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC CARGO_NET_OFFLINE=true "$@"
' offline "$uid" "$gid" "$home" "$@"
