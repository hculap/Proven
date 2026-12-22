#!/bin/bash
# Capacity for the library cache on unbindable tmpfs plus the resident compilers.
# Run only in this disposable hosted experiment. Preserve the observer command.
set -euo pipefail
umask 077
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $RUNNER_ARCH == X64
   && $GITHUB_REPOSITORY == hculap/Proven
   && $GITHUB_RUN_ATTEMPT == 1 && $GITHUB_REF == refs/heads/feat/proven-native
   && $GITHUB_ACTOR == hculap && $GITHUB_TRIGGERING_ACTOR == hculap && $EUID -ne 0 ]]
case "$GITHUB_JOB:$#:${1-}" in
  restore:1:--restore) lock=worker-restore.json ;;
  program:0:) lock=worker-library.json ;;
  *) exit 2 ;;
esac
[[ -z ${GH_TOKEN-} && -z ${GITHUB_TOKEN-} && -z ${PROVEN_SDK_DIGEST-} ]]
[[ "$RUNNER_TEMP" == "$(realpath -e -- "$RUNNER_TEMP")" && -d "$RUNNER_TEMP" && -w "$RUNNER_TEMP" ]]
sdk=out/build/distribution/sdk
[[ -d $sdk/lib/worker-cache && -f $sdk/share/locks/$lock ]]
bytes=$(du -sB1 --apparent-size -- "$sdk/lib/worker-cache" | cut -f1)
gib=$((1024*1024*1024))
add=$(( (bytes+gib-1)/gib+1 ))
(( add >= 1 && add <= 10 ))
disk=$(df -B1 --output=avail "$RUNNER_TEMP" | tail -n1)
(( disk > (add+22)*gib ))
private=$(mktemp -d --tmpdir="$RUNNER_TEMP" proven-program.XXXXXXXX)
[[ -d "$private" && ! -L "$private" && -O "$private" ]]
file="$private/program.swap"
sudo -n install -m 0600 /dev/null "$file"
sudo -n fallocate -l "${add}G" "$file"
sudo -n mkswap "$file" >/dev/null
sudo -n swapon "$file"
echo "Program capacity, library bytes=$bytes, temporary swap GiB=$add"
snapshot(){
  awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree|Dirty|Shmem):/{printf "%s%d ",$1,$2}END{print "KiB"}' /proc/meminfo
  awk '/^full /{print "memory pressure " $0}' /proc/pressure/memory
  df -B1 --output=avail "$PWD" |tail -1
}
snapshot
(
  while sleep 30; do snapshot; done
) &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true' EXIT
python3 -IBS toolchain/worker/companion/assembly.py exercise "--$GITHUB_JOB"
snapshot
