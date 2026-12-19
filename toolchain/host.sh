#!/bin/bash
# Non-destructive preflight. Run in the environment doing the work.
set -euo pipefail
source "$(dirname "$0")/pins.env"
date -u --iso-8601=seconds
uname -smr
nproc
lscpu
grep -E '^(MemTotal|MemAvailable|SwapTotal):' /proc/meminfo
df -B1 .
for setting in memory.max cpu.max memory.swap.max; do
  file=/sys/fs/cgroup/$setting
  if [[ -r $file ]]; then echo "$setting $(cat "$file")"; fi
done
ulimit -a
grep -E '^(TracerPid|SigBlk|SigIgn|Seccomp|NoNewPrivs):' /proc/self/status
for fd in 0 1 2; do test -e "/proc/$$/fd/$fd"; done
for program in bash sha256sum gcc git python3; do
  "$program" --version | sed -n 1p
  sha256sum "$(command -v "$program")"
done
if [[ $(uname -sm) != 'Linux x86_64' ]]; then
  echo 'B01 HOST_ARCH expected Linux x86_64 with x86-64-v3 and AVX2' >&2
  exit 6
fi
ld=/lib64/ld-linux-x86-64.so.2
"$ld" --help | grep -F 'x86-64-v3 (supported, searched)'
grep -qm1 -w avx2 /proc/cpuinfo
[[ $(python3 -c 'import platform; print(platform.python_version())') == "$PYTHON" ]]
[[ $(id -u) != 0 ]]
printf '%s\n' 4.4 "$BASH_VERSION" | sort -VC
printf '%s\n' 8.31 "$(sha256sum --version | awk 'NR==1 {print $NF}')" | sort -VC
