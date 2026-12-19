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
"$repo/toolchain/swap.sh"
env -i PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/fetch.sh" "$PWD"
"$repo/toolchain/offline.sh" "$PWD/home" "$repo/toolchain/bootstrap.sh" "$1"
if [[ $1 == finish ]]; then
  mkdir handoff
  cp upstream/rattle/build/rattle handoff/
fi
