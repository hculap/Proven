#!/bin/bash
set -euo pipefail
stage=$1
case "$stage" in
  first) parents='' ;;
  mir[0-3]) parents=first ;;
  resume) parents='first mir0 mir1 mir2 mir3' ;;
  stage2) parents=resume ;;
  finish) parents=stage2 ;;
  *) exit 2 ;;
esac
repo=$PWD
mkdir -p out/build
cd out/build
mkdir evidence
printf '%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$ImageOS" "$ImageVersion" > evidence/runner.txt
dpkg-query -W -f='${Package}=${Version}\n' | sort > evidence/packages.txt
sha256sum evidence/packages.txt /etc/os-release > evidence/image-components.sha256
for name in $parents; do
  key=SHA_$name
  hash=${!key}
  [[ $hash =~ ^[0-9a-f]{64}$ ]]
  file=incoming/$name/checkpoint.tar.zst
  echo "$hash  $file" | tee -a evidence/incoming.sha256 | sha256sum --strict -c
done
"$repo/toolchain/swap.sh"
env -i PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/fetch.sh" "$PWD"
"$repo/toolchain/guest.sh" bash -euc '
  python3 -IB "$1/toolchain/image.py"
  python3 -IB "$1/toolchain/repeat.py" "$2"
' guest "$repo" "$stage"
if [[ $stage == finish ]]; then
  env -i HOME="$PWD/home" PATH="$PWD/home/.cargo/bin:/usr/bin:/bin" "$repo/toolchain/m0/notices.sh"
  cp handoff/handoff.tar ../handoff.tar
  (cd "$repo" && sha256sum out/handoff.tar) > evidence/handoff.sha256
else
  sha256sum handoff/checkpoint.tar.zst > evidence/handoff.sha256
fi
echo "digest=$(cut -d' ' -f1 evidence/handoff.sha256)" >> "$GITHUB_OUTPUT"
