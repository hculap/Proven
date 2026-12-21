# Signed SDK candidate R9

The [public prerelease](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.8-r9) was built from `eb28db19e760a4a5729c2cd87b154959b521aa1c`. [Workflow 50803165632](https://github.com/hculap/Proven/actions/runs/50803165632) authenticated two independent build results. The [candidate descriptor](descriptor.json) has SHA-256 `6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3`. The [developer release hold](../../DEVELOPER-ACCEPTANCE.md) and original gates still apply.

| Measured subject | SHA-256 |
| --- | --- |
| Distribution archive, both parts concatenated in filename order | `c742c157326322feeba40c7d707621c3ee34ecb0e62e9e06f94b39a3b06f5a6e` |
| Signed manifest | `2295dc8998733469ccd51adbff60fd544cd8c77a54d90f2c590d737b4c4831fb` |
| Sigstore bundle | `5b3761fa2b1460cd0f805957a39dcc4a33d16b8b28bfbc253b6739303bff3622` |
| Component inventory | `4413176c96811236fd1068944b2ba59ad948db0522d073032008cf78938f8bd4` |
| Command binary | `601b547a3cb25206b047aea46044703c44a0d9ca82488e9ebd066c383337a11a` |
| Rattle compiler | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| SDK lock | `9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc` |
| Authenticated review of both builds | `d89b922ae3607c914b24cb81e79deda860808244819c696816f78171b31249d6` |

## Trusted installation

Use an isolated Linux x86-64-v3 machine with AVX2. Follow the [host and storage requirements](../../../release/README.md#install-from-a-trusted-release-notice). The release assets contain the SDK, manifest, component inventory and signature. Obtain the trust kit and digest independently from the operator. They were supplied to the owner through the authenticated project conversation.

Start in a new private directory with the trusted tar. Use the SHA-256 value from the authenticated notice. Stop if that notice is missing or the digest differs.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' "${NOTICE_SHA256:?supply your independent notice digest}" proven-trust-r9.tar | sha256sum --strict -c -
tar -xf proven-trust-r9.tar
TRUST="$PWD/proven-trust-r9"
(cd "$TRUST" && sha256sum --strict -c SHA256SUMS)
```

Follow the installation commands in the verified `README.md`. Download without credentials and install offline. The [versioned quickstart](https://github.com/hculap/Proven/blob/eb28db19e760a4a5729c2cd87b154959b521aa1c/docs/sdk/USER-GUIDE.md) covers the starter and its editable handler.

## Recheck the public offer

Start in an independently reviewed checkout including this evidence directory. The [developer assignment](https://github.com/hculap/Proven/commit/38c848f71af841f77ffb909f02790b93fa75224a) stores the exact signed descriptor.

```bash
set -euo pipefail
umask 077
D=$(mktemp -d)
S=eb28db19e760a4a5729c2cd87b154959b521aa1c
git fetch --no-tags origin refs/heads/ci/proven-developer
ticket=38c848f71af841f77ffb909f02790b93fa75224a
test "$(git log -1 --format=%P "$ticket")" = "$S"
test "$(git diff --name-status "$S" "$ticket")" = "$(printf 'A\ttoolchain/developer/request.json')"
git show "$ticket:toolchain/developer/request.json" >"$D/request.json"
echo "0964981ba35e641a3366f24af8acc3cacbad2a7b351cd6503f63f07e00c57696  $D/request.json" | sha256sum --strict -c -
jq -ecS '.sdk' "$D/request.json" >"$D/sdk.json"
echo "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3  $D/sdk.json" | sha256sum --strict -c -
jq -e --arg rev "$S" '
  .format == "proven.operator.sdk.v1" and .signed == true and
  .identity.revision == $rev and .identity.run == 50803165632 and .identity.attempt == 1 and
  .identity.sourcesSha256 == "c6187321048f0ab6b07609075fe800ac17dba5cab8bf30267a385369405f81db" and
  .identity.ref == "refs/tags/sdk-v0.1.8-r9" and .release.tag == "sdk-v0.1.8-r9" and
  .release.manifestSha256 == "2295dc8998733469ccd51adbff60fd544cd8c77a54d90f2c590d737b4c4831fb" and
  .archiveSha256 == "c742c157326322feeba40c7d707621c3ee34ecb0e62e9e06f94b39a3b06f5a6e" and
  .sdkLockSha256 == "9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc" and
  .cliSha256 == "601b547a3cb25206b047aea46044703c44a0d9ca82488e9ebd066c383337a11a" and
  .operatorSha256 == "9460554cd96e66fef9cfe66e684e3f57d07507b1cc1961387f1a09f8b8e3d774"
' "$D/sdk.json"
cmp "$D/sdk.json" docs/evidence/sdk-r9/descriptor.json
```

## Authentication

The [hosted verifier](https://github.com/hculap/Proven/actions/runs/50803165632/job/156791879812) and independent local verification used the tag, source, workflow identity, original trusted roots and exact signed subject. Offline result SHA-256 `f3d481ea3fc3fce58ec6eac6454391a41b8f37e1bafeb25f3f96f376fecb3572`. Both unchanged offers matched and all 26 one-change controls were refused. The local control log hashes to `9f12ab56891ddfc57499fe784981c818699ee3bfd1eb04b2fa1ad85c45e07b85`.

[Unsigned preflight](https://github.com/hculap/Proven/actions/runs/50800249758) returned `NEEDS_PURPOSE_REVIEW` on installation. Its host image and ordering of the component license sections differed from the signed builds. Only the two signed builds are paired. Timing, process and installation decisions require the separate signed observations.

## Signed installation findings

The [independent review](REVIEW.md) retained the two failed installation jobs. Each stopped for a purpose decision on 1,329 events, including the test theorem invocation at `check/432`. On each host the initial observer lacked a matching spawn input for that compiler path. The reconstructed diagnostic launcher, previous measured compiler on the same host, matching file identity and action records support the limited classification. The classification supplies no second byte measurement.

The [separate inventory](https://github.com/hculap/Proven/actions/runs/50815523311) is pinned to `a5440eb55c4457121a1df939215996803e59bd07167b99f724907c7c04918166`. Across twelve source archives the original guest histories and both installations matched. The technical review index covered 327 inputs, SHA-256 `dbb41f0c07870f6b6b488a6b83a942214491838b664859165bb8aabdd9503d7c`. The coordinating engineer's separate 162-input index has SHA-256 `f1a71dfc3addb00090e27676bf621c13f5866e44f63ca6482233ac97f01e3f13`. The original size estimate for an older download failed in the local reader. Computing the exact stored ZIP length from the R9 signed asset sizes, names and headers gave 2,284,946,335 bytes for each transfer. A second local comparison first looked for the older clock log paths. The corrected comparison checked the timing worker's clock, transfers, warm result and both independent lane summaries.

The [qualification worker](https://github.com/hculap/Proven/actions/runs/50816927275/job/156829242499) checked all 155 exported records against the authorized observations. [Qualification](qualification.json) returned `CANDIDATE_CROSS_CHECKED`. The [comparison](differences.json) records no outstanding differences. The resulting Hello executable has SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. The broken proof published nothing.

## SI05 observations

Times are seconds rounded from [the signed measurements](timings.json). The installation and diagnostic workers are independent. Standard test and mutation commands ran after proof. The separate [developer workflow](../../DEVELOPER-ACCEPTANCE.md) exercises the installed CLI, background queue, watcher and MCP.

| Worker and interval | Seconds |
| --- | ---: |
| Installed, transfer | 42.990 |
| Installed, installation | 65.675 |
| Installed, new through first response | 184.039 |
| Installed, cold dev through response | 176.336 |
| Installed, edited dev through response | 148.877 |
| Installed, build | 170.027 |
| Diagnostics, cold filtered baseline | 107.599 |
| Diagnostics, edit to diagnostic | 1.845 |
| Diagnostics, broken CLI / MCP | 1.828 / 1.536 |
| Diagnostics, repair to check | 1.831 |
| Diagnostics, edit through all client comparisons | 26.344 |
| Diagnostics, first unfiltered run requiring the sibling test target | 111.039 |
| Diagnostics, restored prove / test / mutate | 114.587 / 149.922 / 269.804 |

## Verify the published observations

Run from a trusted checkout while the original assets are available.

~~~bash
set -euo pipefail
umask 077
work=$(mktemp -d)
gh api repos/hculap/Proven/actions/artifacts/17445017218/zip >"$work/replay.zip"
echo "3246c31d5f90c30d2f142096d9b82cf8f929d5ff23345fa2f2575352fcc56958  $work/replay.zip" | sha256sum --strict -c -
for path in qualification.json first/timings.json comparison/differences.json
do
  unzip -p "$work/replay.zip" "replay/$path" | cmp - "docs/evidence/sdk-r9/${path##*/}"
done
unzip -p "$work/replay.zip" replay/review.json >"$work/review.json"
echo "e033c7f110c4ff2ee81495afeb2ed323d2e7c79f81ef90dff2cf11ba7e04359e  $work/review.json" | sha256sum --strict -c -
echo "1203f367e22daba3f1da71a3a07b9446b971d0e13acd1463896d4f7a845a3d29  docs/evidence/sdk-r9/qualification.json" | sha256sum --strict -c -
python3 -IBS tests/sdk/warm_latency.py docs/evidence/sdk-r9/timings.json
~~~
