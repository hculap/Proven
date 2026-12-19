#!/bin/bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $RUNNER_ARCH == X64 ]]
# Name resolution of std peaks above the physical memory on this VM.
# Add only the missing swap, with no persistent changes or changes to /etc.
swap=$(awk '/^SwapTotal:/ {print int($2/1024/1024)}' /proc/meminfo)
if (( swap < 8 )); then
  sudo -n install -m 600 /dev/null "$RUNNER_TEMP/proven.swap"
  sudo -n fallocate -l "$((8 - swap))G" "$RUNNER_TEMP/proven.swap"
  sudo -n mkswap "$RUNNER_TEMP/proven.swap"
  sudo -n swapon "$RUNNER_TEMP/proven.swap"
fi
