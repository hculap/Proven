#!/bin/bash
# Invoked only on a fresh public GitHub-hosted VM. No changes to the host server.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $RUNNER_ARCH == X64 ]]
repo=$PWD
mkdir -p out/build
cd out/build
mkdir evidence
if [[ -d ../incoming ]]; then mv ../incoming incoming; fi
printf '%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$ImageOS" "$ImageVersion" > evidence/runner.txt
dpkg-query -W -f='${Package}=${Version}\n' | sort > evidence/packages.txt
sha256sum evidence/packages.txt /etc/os-release > evidence/image-components.sha256
# Name resolution of std peaks above the physical memory on this VM.
# Add only the missing swap, with no persistent changes or changes to /etc.
swap=$(awk '/^SwapTotal:/ {print int($2/1024/1024)}' /proc/meminfo)
if (( swap < 8 )); then
  sudo -n install -m 600 /dev/null "$RUNNER_TEMP/proven.swap"
  sudo -n fallocate -l "$((8 - swap))G" "$RUNNER_TEMP/proven.swap"
  sudo -n mkswap "$RUNNER_TEMP/proven.swap"
  sudo -n swapon "$RUNNER_TEMP/proven.swap"
fi
env -i PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/fetch.sh" "$PWD"
"$repo/toolchain/offline.sh" "$PWD/home" "$repo/toolchain/bootstrap.sh" "$1"
if [[ $1 == finish ]]; then
  mkdir handoff
  cp upstream/rattle/build/rattle handoff/
fi
