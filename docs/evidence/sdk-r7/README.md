# Signed SDK candidate R7

The [public prerelease](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.6-r7) comes from `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. [Workflow 50648173839](https://github.com/hculap/Proven/actions/runs/50648173839) built the same payload twice, compared both manifests, signed the result and verified the signature before publication. The [descriptor](descriptor.json) records the source, jobs, authority, public assets, evidence IDs and checked digests. Its SHA-256 is `88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024`. This page records publication only. The ledger tracks installation, proof and application acceptance separately.

| Measured subject | SHA-256 |
| --- | --- |
| Distribution archive, both parts concatenated in filename order | `f22cd2feb90c1305409d8c4e60de558d1705a5453dcbd577f93ad2ec26d30bd9` |
| Signed manifest | `f93f49062e0cd9c9875093621d94f999f7d2bd8bbacba4bc601aeef780b6731d` |
| Sigstore bundle | `ae9dcab8198a17b9c99ba6d5a20501ac95c985aa5add31f4a94380f8bcc9df3d` |
| Component inventory | `f8a6fabc9462d8133e51ba0e7305a42a8a124d80f0a0038542ef29342a28c4d6` |
| Command binary | `2de7ae0921f1be4de74664062e041a10d3007b15ddec97df71d86ad5b6137072` |
| Rattle compiler | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| SDK lock | `ccf5637ec8c3eb7af2b0d5ea4f11e900dc00221ade1b614eca77627ad9b6eb1d` |
| Authenticated review of both builds | `cfe910b4a8aea0ec98029beea0b6a607310f88dca7d8f848b774fbc89477b6e1` |

## Trusted installation

Use an isolated Linux x86-64-v3 machine with AVX2. Follow the [host and storage requirements](../../../release/README.md#install-from-a-trusted-release-notice). The release assets contain the SDK, manifest, component inventory and signature. Obtain the trust kit and digest independently from the operator. They were supplied to the owner through the authenticated project conversation.

Start in a new private directory with the trusted tar. Use the SHA-256 value from the authenticated notice. Stop if that notice is missing or the digest differs.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' "${NOTICE_SHA256:?supply your independent notice digest}" proven-trust-r7.tar | sha256sum --strict -c -
tar -xf proven-trust-r7.tar
TRUST="$PWD/proven-trust-r7"
(cd "$TRUST" && sha256sum --strict -c SHA256SUMS)
```

Follow the installation commands in the verified `README.md`. Download without credentials and install offline. The [versioned quickstart](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/docs/sdk/USER-GUIDE.md) covers the starter and its editable handler.

## Recheck the public offer

Use a reviewed full checkout containing the protected tag and the studies queue history. The descriptor can also be recovered from [the calibration ticket](https://github.com/hculap/Proven/blob/6ad3cbe2b63500c1a8485f717619990c171a4707/policy/assessments.json). Its sole assignment has no model participant. Public inspection of the offer does not execute programs from the archive.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
git fetch --no-tags origin refs/heads/ci/proven-studies
git show 6ad3cbe2b63500c1a8485f717619990c171a4707:policy/assessments.json \
  | jq -cS '.trials[] | .sdk' >"$work/ticket-sdk.json"
cmp "$work/ticket-sdk.json" docs/evidence/sdk-r7/descriptor.json
sha256sum docs/evidence/sdk-r7/descriptor.json
```

The operator’s independent checks obtained identical candidate records from two reviewers. Both checked the public manifest, component inventory and Sigstore bundle without credentials. In a separate local refusal suite, all 26 one-change controls were rejected, and the unchanged offer still passed. That check uses the signed publication record. Full archive transfer and installed helper classification require independent hosted observations.
