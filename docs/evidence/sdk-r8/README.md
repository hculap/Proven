# Signed SDK candidate R8

The [public prerelease](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.7-r8) comes from `7dde37421827058d57ae24aa291c838d573a4dab`. [Workflow 50764891098](https://github.com/hculap/Proven/actions/runs/50764891098) built the same payload twice, compared both manifests, signed the result and verified the signature before publication. The [descriptor](descriptor.json) records the source, jobs, authority, public assets, evidence IDs and checked digests. Its SHA-256 is `eaafe72ff54eca6f9be726e9ef308f1774b134fa1ce623493ba1dd6025c60704`. The ledger tracks application and release acceptance separately.

| Measured subject | SHA-256 |
| --- | --- |
| Distribution archive, both parts concatenated in filename order | `dd8d63c514f8c333f567d85dc7af027b57b0a3f4c17d5db2caef12848bb6f601` |
| Signed manifest | `2e8a12c259e6bdcdb4bf91512da227c4773e13cdf1ecb7fa23d1ea3fb932f55f` |
| Sigstore bundle | `8bdb707b8fd12e581a3782e14e5743d849d79f7b7de89f214c7b19879c3fc3ef` |
| Component inventory | `b0f3144ae2f439a1bcf6738ea693119f4c29360a508c4bac03afd56ac96821c6` |
| Command binary | `3f72319f8dd39ee7bcb71dc4efe91752d86a154e8dc77cba7e786d0f488c4d9a` |
| Rattle compiler | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| SDK lock | `ac7a39f687dd21d69bcfcbe8402b7df48f82bb8df44c634e364eef2992347144` |
| Authenticated review of both builds | `d122b932ecfd017387c1913d620fc78ac4f2fd50019f77b1f37a98a771cf0cc5` |

## Trusted installation

Use an isolated Linux x86-64-v3 machine with AVX2. Follow the [host and storage requirements](../../../release/README.md#install-from-a-trusted-release-notice). The release assets contain the SDK, manifest, component inventory and signature. Obtain the trust kit and digest independently from the operator. They were supplied to the owner through the authenticated project conversation.

Start in a new private directory with the trusted tar. Use the SHA-256 value from the authenticated notice. Stop if that notice is missing or the digest differs.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' "${NOTICE_SHA256:?supply your independent notice digest}" proven-trust-r8.tar | sha256sum --strict -c -
tar -xf proven-trust-r8.tar
TRUST="$PWD/proven-trust-r8"
(cd "$TRUST" && sha256sum --strict -c SHA256SUMS)
```

Follow the installation commands in the verified `README.md`. Download without credentials and install offline. The [versioned quickstart](https://github.com/hculap/Proven/blob/7dde37421827058d57ae24aa291c838d573a4dab/docs/sdk/USER-GUIDE.md) covers the starter and its editable handler.

## Recheck the public offer

Use a reviewed full checkout containing the protected tag and the studies queue history. The descriptor can also be recovered from [the calibration ticket](https://github.com/hculap/Proven/blob/e1cc3f074ad3973c5d56b385baf94aa31a685b99/policy/assessments.json). Its sole assignment has no model participant. Public inspection of the offer does not execute programs from the archive.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
git fetch --no-tags origin refs/heads/ci/proven-studies
git show e1cc3f074ad3973c5d56b385baf94aa31a685b99:policy/assessments.json \
  | jq -cS '.trials[] | .sdk' >"$work/ticket-sdk.json"
cmp "$work/ticket-sdk.json" docs/evidence/sdk-r8/descriptor.json
sha256sum docs/evidence/sdk-r8/descriptor.json
```

## Publication checks

I compared the offline verification result against a second independent read. The result digest was `96fc5d71adb3de885a95cdd21fdc5cf2ed762550adca78408bb9262d92b0846d`. The [GitHub verifier](https://github.com/hculap/Proven/actions/runs/50764891098/job/156664651966) used its own signer expression. Both checks agreed on the signer, source, tag, repository identity and signed subject. The independently acquired manifest, inventory and signature agree with the publication. Two reviewers checked the unchanged offer, the 26 one-change refusals and the restored control.

The [unsigned preflight](https://github.com/hculap/Proven/actions/runs/50761926458) produced the same SDK archive. Its installation observer returned exit 6 with `NEEDS_PURPOSE_REVIEW` for 1,329 process observations. Its timing worker succeeded. The signed installation and timing records require their own review.

The [signed calibration](https://github.com/hculap/Proven/actions/runs/50770194740) completed all eight commands without a model session. The acquisition replay checked all 434 entries and restored the authenticated receipt `9d55aad873c9fba439f8326c5bf11be7c8e006f1af8a4b4aaa128d83a947519a`. See also the [starter material comparison](../../observations/ag03-50764891098/README.md).
