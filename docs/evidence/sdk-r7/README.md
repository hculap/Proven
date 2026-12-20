# Signed SDK candidate R7

The [public prerelease](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.6-r7) comes from `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. [Workflow 50648173839](https://github.com/hculap/Proven/actions/runs/50648173839) built the same payload twice, compared both manifests, signed the result and verified the signature before publication. The [descriptor](descriptor.json) records the source, jobs, authority, public assets, evidence IDs and checked digests. Its SHA-256 is `88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024`. The ledger tracks application and release acceptance separately.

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

The operator’s independent checks obtained identical candidate records from two reviewers. Both checked the public manifest, component inventory and Sigstore bundle without credentials. In a separate local refusal suite, all 26 one-change controls were rejected, and the unchanged offer still passed. That check uses the signed publication record. The hosted qualification below covers both full transfers and the purposes of installed helpers.

## Distribution verdict

[Inventory run 50655200357](https://github.com/hculap/Proven/actions/runs/50655200357) and [corrected review 50655972580](https://github.com/hculap/Proven/actions/runs/50655972580/job/156307854888) passed the [qualification procedure](../../../release/QUALIFICATION.md). The [candidate result](qualification.json) is `CANDIDATE_CROSS_CHECKED`. The two independent workers agreed on the [nine product hashes](differences.json), including the exact executable. The [raw timing record](timings.json) includes the host, job, clocks, proof actions, cache observations, refusal statuses and resource samples. These measurements cover the starter and SDK on R7. The inventory, extension and general-purpose application trials have separate records.

The original [installed](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684710) and [second](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684760) installation jobs failed. Each command exercise succeeded and each observer exited 6, leaving Actions step status 1. In each kernel trace, 1,329 of 5,044 product execution events required purpose judgments. No events were lost. Event `check/432` had a compiler path without a matching spawn input. An independent reviewer reconstructed the generated launcher for `hello.tests.dev`, matched the measured script and compiler on that worker and attributed the diagnostic process. The [corrected review and technical records](https://github.com/hculap/Proven/blob/1627c90c6d280fa54f2f06ac9ea98f9422a88f7f/policy/qualification.json) bind each decision to its underlying record. Both histories replayed without delegation of CLI implementation to Python.

The first operator review in [50655760836](https://github.com/hculap/Proven/actions/runs/50655760836) incorrectly counted two deliberately rejected proofs as publications. That ticket is superseded. Both jobs from the signed run retain seven build inputs per job. Each has six executed verification and publication pairs plus a rejected `initial-returns-clause-examples` proof with zero publications. The corrected ticket changes the review text and references only. The technical judgments, inventory, timing and comparison bytes agree. The two qualification results differ only in `reviewSha256`.

| Evidence from the signed release | Result |
| --- | --- |
| [Build](https://github.com/hculap/Proven/actions/runs/50648173839/job/156283497559) and [repeat](https://github.com/hculap/Proven/actions/runs/50648173839/job/156283497524) | The compiler substitution control in `distribution/compiler-refusal.json` returned `SDK_PIN`, exit 3, twice. |
| [Installed command exercise](../../../tests/sdk/quickstart.py) | All nine commands, help, JSON, usage errors, name collisions, stale receipt and exchanged executable controls. Usage returned 2, collisions and stale inputs 3, the broken proof 4. Both loopback development servers stopped on interrupt. |
| Original Hello `p-f7849ece52cc1540531d57e1c1c951aa` | `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` |
| Edited Hello `p-070027b78a67309915ea079de9a30f08` | `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f` |
| [Standalone](https://github.com/hculap/Proven/actions/runs/50648173839/job/156300461214) and [second execution](https://github.com/hculap/Proven/actions/runs/50648173839/job/156304894080) | The original executable ran without the SDK. Both independent HTTP checks of the greeting and schema passed. |
| [Controlled update](../../../toolchain/release/updates.py) | Upgrade from the previous signed R6 and all nine refusal controls passed. Rejected updates kept the earlier installation. |

## Independent review and timings

See the [independent SI04 and SI05 judgments, sources and measured intervals](REVIEW.md). The [compiler bootstrap](../foundation/resources.json) ran separately.

## Verify the published observations

Use a private working directory in a reviewed checkout. This checks the selected raw records against the GitHub replay and verifies the corrected review binding. The [full procedure](../../../release/QUALIFICATION.md) also authenticates the large download artifacts, original job metadata and signed release.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
gh api repos/hculap/Proven/actions/artifacts/17377694275/zip >"$work/replay.zip"
echo "d49476ba56f8971905fd125de89c9fef479ee2e206a05d49972c06405fd91852  $work/replay.zip" | sha256sum --strict -c -
for path in qualification.json first/timings.json comparison/differences.json; do
  unzip -p "$work/replay.zip" "replay/$path" | cmp - "docs/evidence/sdk-r7/${path##*/}"
done
unzip -p "$work/replay.zip" replay/review.json >"$work/review.json"
echo "4964965ca7c8cef098c4cc33b0c2d36efdc2bb274b87099b45adeb9307b5a247  $work/review.json" | sha256sum --strict -c -
echo "223bd26ae76253fae16656d0398d1c1e2e132220f9007b6971b950f8c4753336  docs/evidence/sdk-r7/qualification.json" | sha256sum --strict -c -
```
