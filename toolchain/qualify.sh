#!/bin/bash
# Direct reproduction with the complete upstream bootstrap command. Run in
# an empty scratch directory on an isolated, reviewed x86-64-v3 Linux image.
set -euo pipefail
repo=$(realpath "$(dirname "$0")/..")
work=$PWD
[[ $work != "$repo" && -z $(find . -mindepth 1 -maxdepth 1 -print -quit) ]]
"$repo/toolchain/host.sh"
mkdir evidence
id=local-$(cat /proc/sys/kernel/random/uuid)
echo "$id" > evidence/run-id
(
  cd "$repo"
  git diff --exit-code HEAD
  git ls-files -z | xargs -0 sha256sum > "$work/evidence/proven.sha256"
  git rev-parse HEAD
) > evidence/runner.txt
if [[ $# == 1 ]]; then
  sha256sum "$1" > evidence/image.sha256
else
  printf '%s\n' 'No image digest supplied. Local experiment only.' > evidence/image.unverified
fi
echo "$id" >> evidence/runner.txt
env -i PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/fetch.sh" "$work"
env -i HOME="$work/home" PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/m0/prepare.sh"
env -i HOME="$work/home" PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/validator.sh" "$work" fetch
env -i HOME="$work/home" PATH="$work/home/.cargo/bin:/usr/bin:/bin" "$repo/toolchain/m0/notices.sh"
offline=("$repo/toolchain/offline.sh" "$work/home")
"${offline[@]}" "$repo/toolchain/bootstrap.sh" full
sha=$(sha256sum upstream/rattle/build/rattle | cut -d' ' -f1)
"${offline[@]}" "$repo/toolchain/m0/resolve-check.sh"
"${offline[@]}" "$repo/toolchain/validator.sh" "$work" install
phase=("${offline[@]}" "$repo/toolchain/m0/check.sh")
"${phase[@]}" tools "$sha" "$id"
sha256sum evidence/tools.json | tee evidence/tools.sha256
parent=$(cut -d' ' -f1 evidence/tools.sha256)
result=0
for name in network-tests network-probe proof; do
  "${phase[@]}" "$name" "$sha" "$id" --tools-receipt "$parent" || result=1
done
sha256sum -c evidence/tools.sha256
find evidence -type f -print0 | sort -z | xargs -0 sha256sum > checksums.txt
echo "Review evidence/proof/{positive,faulty,syntax,repeat} and evidence/proof/interrupted.* before the M0c decision."
exit "$result"
