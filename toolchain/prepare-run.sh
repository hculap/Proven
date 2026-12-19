#!/bin/bash
# Called only by a controller using a reviewed source checkout and compiler pin.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $RUNNER_ARCH == X64 ]]
repo=$PWD
work=$repo/out/build
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git diff --exit-code HEAD
"$repo/toolchain/swap.sh"
mkdir -p "$work/evidence"
git ls-files -z | xargs -0 sha256sum > "$work/evidence/proven.sha256"
cd "$work"
printf '%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$ImageOS" "$ImageVersion" > evidence/runner.txt
id=gh-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT
printf '%s\n' "$id" > evidence/run-id
dpkg-query -W -f='${Package}=${Version}\n' | sort > evidence/packages.txt
sha256sum evidence/packages.txt /etc/os-release > evidence/image-components.sha256
env -i PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/fetch.sh" "$work"
env -i HOME="$work/home" PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/m0/prepare.sh"
env -i HOME="$work/home" PATH=/usr/bin:/bin:/usr/sbin "$repo/toolchain/validator.sh" "$work" fetch
env -i HOME="$work/home" PATH="$work/home/.cargo/bin:/usr/bin:/bin" "$repo/toolchain/m0/notices.sh"
cp "$repo/toolchain/compiler.lock.json" evidence/
sha=$(jq -er .compilerSha256 evidence/compiler.lock.json)
[[ $sha =~ ^[0-9a-f]{64}$ ]]
echo "$sha  ../incoming/rattle" | sha256sum -c
test ! -e upstream/rattle/build/rattle
install -m 555 ../incoming/rattle upstream/rattle/build/rattle
"$repo/toolchain/guest.sh" "$repo/toolchain/m0/check.sh" preflight "$sha" "$id"
printf 'COMPILER=%s\nIDENTITY=%s\n' "$sha" "$id" >> "$GITHUB_ENV"
