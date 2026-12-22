#!/bin/bash
# Only this isolated, unsigned upstream build needs the original memory
# allowance for std in addition to the entire read-only SDK on tmpfs.
set -euo pipefail
umask 077
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $RUNNER_ARCH == X64
   && $GITHUB_REPOSITORY == hculap/Proven && $GITHUB_JOB == commission
   && $GITHUB_RUN_ATTEMPT == 1 && $GITHUB_REF == refs/heads/feat/proven-native
   && $GITHUB_ACTOR == hculap && $EUID -ne 0 && $# == 0 ]]
[[ -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && -z ${PROVEN_SDK_DIGEST-} ]]
[[ "$RUNNER_TEMP" == "$(realpath -e -- "$RUNNER_TEMP")" && -d "$RUNNER_TEMP" && -w "$RUNNER_TEMP" ]]
sdk=out/build/distribution/sdk
[[ -d $sdk && -f $sdk/sdk.lock.json ]]
# Reserve one additional GiB beyond the resident SDK data, including
# per-inode overhead. Use only a runner-local, nonpersistent swap file.
bytes=$(du -sB1 --apparent-size -- "$sdk" | cut -f1)
gib=$((1024*1024*1024))
add=$(( (bytes+gib-1)/gib+2 ))
(( add >= 1 && add <= 16 ))
disk=$(df -B1 --output=avail "$RUNNER_TEMP"|tail -n1)
(( disk > (add+22)*gib ))
private=$(mktemp -d --tmpdir="$RUNNER_TEMP" proven-commission.XXXXXXXX)
[[ -d "$private" && ! -L "$private" && -O "$private" ]]
file="$private/sdk.swap"
sudo -n install -m 0600 /dev/null "$file"
sudo -n fallocate -l "${add}G" "$file"
sudo -n mkswap "$file" >/dev/null
sudo -n swapon "$file"
echo "Commission memory, SDK bytes=$bytes, temporary swap GiB=$add"
snapshot(){
  awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree|Dirty|Shmem):/{printf "%s%d ",$1,$2}END{print "KiB"}' /proc/meminfo
  awk '/^full /{print "memory pressure " $0}' /proc/pressure/memory
  df -B1 --output=avail "$PWD" |tail -1
}
snapshot
# Report only aggregate system counters, never environment or command data.
# The same unprivileged process runs the original two commands in order.
(
  while sleep 30; do snapshot; done
) &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true' EXIT
nice -n 8 python3 -IBS toolchain/worker/companion/assembly.py exercise
snapshot
nice -n 8 python3 -IBS toolchain/worker/companion/cache.py cold
snapshot
