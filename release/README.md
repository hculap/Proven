# Authenticating a Proven SDK release

[SI04](../docs/POC-TRUST-SCOPE.md) covers the bytes a user downloads.
A local assembly, unsigned archive or passing control test leaves SI04 open.
The operator records actual publication, verification, installation and
update evidence separately from [SDK05](../docs/POC-SDK-SCOPE.md) and T14.

## Install from a trusted release notice

Use a regular unprivileged user on Linux x86-64-v3 with AVX2, glibc
hardware-capability support, a working `C.UTF-8` locale, `locale`,
Bash, GNU coreutils, findutils, tar, cmp,
awk, grep, sed, flock, procps, jq, zstd and curl. In particular, keep
`nproc` and `flock` for development checks, `mktemp`, `od`, `timeout`,
`whoami`, `date`, `ps`, `pgrep` and `sleep` for the pinned Rattle and
Bazel test runners, and `/usr/bin/kill` for terminating a timed-out
process group. Obtain a current official GitHub CLI
supporting the [attestation verify flags](https://cli.github.com/manual/gh_attestation_verify)
through an independently trusted channel. The developer needs no Python,
Rust, Bazel or compiler setup.

A trusted operator supplies the reviewed `install.sh` and `download.sh`,
the version-specific policy and current Sigstore roots through an
authenticated channel separate from the release. Verify their hashes against
that notice. Never execute a script from the download directory or trust a
key, policy or checksum advertised only there. Stop if the notice, trusted
roots or previous installation is in doubt.

In these examples `TRUST` is the absolute physical directory holding the
trusted files for the intended version. Use a user-controlled work directory,
an existing private parent and new absolute destination paths. The download
uses public HTTPS without credentials. The installation itself needs no
network. Keep other writers out of the parent, download and trust directories.

```bash
set -euo pipefail
POLICY=$TRUST/policy.json
ROOTS=$TRUST/trusted_root.jsonl
VERSION=$(jq -er .compatibility.proven "$POLICY")
SEQUENCE=$(jq -er .sequence "$POLICY")
TAG=sdk-v$VERSION-r$SEQUENCE
DOWNLOADS=$PWD/download-$TAG
mkdir -p "$HOME/.local"
PREFIX=$HOME/.local/proven
env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p "$TRUST/download.sh" \
  "$TAG" "$VERSION" "$SEQUENCE" "$DOWNLOADS"
env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p "$TRUST/install.sh" \
  install "$POLICY" "$ROOTS" "$DOWNLOADS" "$PREFIX"
export PATH="$PREFIX/current/bin:$PATH"
proven new my-api
cd my-api
proven dev
```

The [GitHub download limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)
is under 2 GiB per asset. The downloader fetches two numbered parts and
joins them locally. Allow space for both parts and the reconstructed archive.
Both parts remain untrusted. The signed manifest covers the SHA-256 and
exact size of the complete archive. A reordered, truncated or mixed download
must fail the pre-extraction checks. No split utility is needed on the client.

For an upgrade, obtain the next trusted notice, refresh the variables, fetch
into a new directory and use the same `PREFIX`.

```bash
env -i PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -p "$TRUST/install.sh" \
  update "$POLICY" "$ROOTS" "$DOWNLOADS" "$PREFIX"
```

The installer authenticates the manifest first. It checks compatibility,
SBOM, compressed bytes and layout before extraction. It compares all
extracted paths, modes, links and file hashes to the authenticated inventory
and checks the ELF architecture of the CLI, compiler and Bazel without
launching them. A private staging directory and same-filesystem rename
activate `current -> releases/<stem>/sdk`. Updates require a higher
sequence, no version downgrade, a changed archive and no escaping symlinks.
Previous generations remain in place. Each has `manifest.json`,
`sigstore.json`, `verification.json`, `sbom.json` and `policy.sha256`
beside `sdk/`. The parent must support local locking and atomic rename.
Retained local receipts help detect rollback. Someone who can change the
trusted notice or the user's entire installed tree is outside this boundary.

The starter of 0.1.9 differs from earlier ones, and the review of an SDK
covers only its own starter. After the upgrade a Hello project from an older
SDK still runs as an unverified preview, but `build`, `prove`, `check` and
`test` refuse it. Create a project with `proven new` and copy your files
over. A project with an operator's grant needs a new grant for the new SDK.

Only exit 0 means success. Exit 2 indicates incorrect usage, 3 a refusal
and 6 a setup or availability failure. Preserve stderr and treat all other
failures as incomplete. Reconcile any interrupted switch with the authenticated
receipts before retrying. Never delete an existing prefix to bypass refusal.

## Operator trust inputs

On a trusted connected workstation refresh the public verification material
on every import with `gh attestation trusted-root > trusted_root.jsonl`.
Authenticate that file and policy separately to users. Follow
[GitHub’s offline verification guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)
and [trusted-root documentation](https://cli.github.com/manual/gh_attestation_trusted-root).
Keyless verification binds the public roots to the GitHub Actions issuer,
the reviewed signer revision, workflow, tag, repository and source commit.
The verifier pins repository ID `1503483368` and owner ID `2321124` from
the coordinator's authenticated [repository metadata](https://api.github.com/repos/hculap/Proven)
check on 2026-12-19 at 23:11 UTC. Review any change to these identities.
Only one verified, timestamped SLSA v1 manifest subject from the named
GitHub-hosted workflow is accepted.

Set `VERSION`, `SEQUENCE`, `REVISION` and `SIGNER_REVISION` from the
approved release plan, independently verifying the tag's source and
workflow commit. Use full lowercase commit IDs. `BASE` must be a trusted
reviewed checkout and `ROOTS` the independently refreshed root file.
Use the reviewed compiler lock and pins, with LLVM from the pinned host
tool inventory and Zig from [zig.env](../toolchain/sdk/zig.env). For the
[initial profile](../toolchain/pins.env) the builder reported LLVM 23.1.0
in `50550584193/rust/versions.log`. Review a new profile before changing
any value. Never derive policy from a candidate manifest.

```bash
set -euo pipefail
LOCK=$BASE/toolchain/compiler.lock.json
PINS=$BASE/toolchain/pins.env
jq -cnS --arg roots "$(sha256sum "$ROOTS" | cut -d' ' -f1)" \
  --arg ref "refs/tags/sdk-v$VERSION-r$SEQUENCE" --arg revision "$REVISION" \
  --arg signer "$SIGNER_REVISION" --arg version "$VERSION" --argjson seq "$SEQUENCE" \
  --arg compiler "$(jq -er .compilerSha256 "$LOCK")" \
  --arg bootstrap "$(sha256sum "$LOCK" | cut -d' ' -f1)" \
  --arg upstream "$(jq -er .upstream "$LOCK")" \
  --arg bazel "$(sed -n 's/^BAZEL=//p' "$PINS")" \
  --arg bazelSha "$(sed -n 's/^BAZEL_SHA256=//p' "$PINS")" \
  --arg rust "$(sed -n 's/^RUST=//p' "$PINS")" \
  '{format:"proven.verification.v1", trustedRootSha256:$roots, sourceRef:$ref,
    signerRevision:$signer, sourceRevision:$revision, sequence:$seq,
    compilerSha256:$compiler, bootstrapLockSha256:$bootstrap, bazelSha256:$bazelSha,
    compatibility:{sdkFormat:1,target:"x86_64-linux-v3",proven:$version,
      rattleRevision:$upstream,anttRevision:$upstream,bazel:$bazel,rust:$rust,
      llvm:"23.1.0",zig:"0.15.2"}}' > policy.json
```

## Build and publication boundary

Use the [offline SDK assembly procedure](../toolchain/distribution/README.md)
to build the native host against its measured seal and check the archive
in a fresh tree. Only the tagged release path creates a signing candidate.
An unsigned preflight uses a separate manifest format and has no release
sequence. Do not send it to the signer.

The unprivileged builder needs Python 3.12 and `/usr/bin/zstd`. Retain the
pinned tool versions and commands. Finish staging the complete SDK, including
the accepted compiler, dependencies, licenses, `share/runtime/` and
`share/templates/hello/`, before measuring `sdk.lock.json` with the
[Rust integrity module](../tools/proven/src/integrity.rs). Build the
native `bin/proven` against that seal. Supply independent expected hashes
from the reviewed build receipts. Keep the staging tree immutable and use
a new output directory outside it.

```bash
python3 -IB release/assemble.py "$SDK" "$DIST" \
  --sequence "$SEQUENCE" --source-ref "refs/tags/sdk-v$VERSION-r$SEQUENCE" \
  --source-revision "$REVISION" --run-id "$RUN" --attempt "$ATTEMPT" \
  --cli-sha256 "$CLI_SHA256" --sdk-lock-sha256 "$SDK_LOCK_SHA256" \
  --runtime share/runtime --starter share/templates/hello
```

`assemble.py` reconciles the complete inventory, bootstrap receipt, CLI
and dependency metadata. It emits an `unsignedManifest` reference on stdout.
The three outputs use stem `proven-VERSION-rSEQUENCE-x86_64-linux-v3`.

* `.tar.zst` contains a sorted GNU archive with normalized modes, epoch
  timestamps, numeric owner 0, direct parent directories and internal links.
  The manifest authenticates the compressed bytes and a separate listing
  digest. The listing uses type, path and link target or `-`, separated by
  tabs and terminated by LF.
* `.sbom.json` uses [CycloneDX 1.6](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json).
  It reconciles Cargo dependencies, compiler notices and offline repository
  input hashes. `proven:notice` properties refer to included terms. Registry
  metadata and patches are files. Review the licenses and redistribution
  notices separately before publishing.
* `.manifest.json` is canonical compact sorted UTF-8 JSON with a trailing
  LF. It binds the source, run, attempt, compatibility, compiler, CLI, SDK
  inventory, notices, dependency locks and both assets.

The [Bazel Central Registry terms](https://github.com/bazelbuild/bazel-central-registry/blob/caf9df1bb904a995c0ebb09ce8314ce4ca69cc63/LICENSE)
apply to the registry files distributed under their original content hashes.
The [bill generator](sbom.py) binds those file records to the included
Apache-2.0 license at `share/notices/repository/notices/cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`.
Keep individual headers and module-specific terms intact. Dependency
archives retain separate notice records. The unsigned preflight at
[50572984497](https://github.com/hculap/Proven/actions/runs/50572984497)
included the same license bytes in its measured SDK lock. The first
candidate's earlier bill names registry files by origin and digest.
Reproduce that format with its original source at
`15bcc550233546668985bb906ffab639e781e170`.

The signing and publication operator separately authenticates these inputs
and the approved source. Keep signing authority outside test jobs, source,
agent workspaces and logs. In the dedicated `hculap/Proven/.github/workflows/release.yml`
tag workflow the agreed interface is
[actions/attest at the pinned revision](https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/action.yml)
with `subject-path` set to the single manifest. Preserve its default
[subject basename](https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/src/subject.ts#L124-L135)
and default SLSA provenance. Copy `bundle-path` unchanged to the fourth
logical asset `<stem>.sigstore.json`. The [candidate workflow and review](RELEASE.md)
publish five files under `sdk-vVERSION-rSEQUENCE`. The signed manifest,
signature bundle and SBOM each travel as one file. The archive travels as
`.tar.zst.part01` and `.tar.zst.part02`. Rejoin the parts in order and
authenticate the complete archive as described above.
Preserve the verified bundle, identities, public roots, workflow evidence
and independent trust-channel record for review.

## Independent observations

Run on a disposable supported host with an empty user prefix and two
different real authenticated versions. Supply the same fresh public roots
for both trusted policies. `OTHER_ROOTS` must contain valid independently
obtained Sigstore root material for a different authority that cannot
authenticate the signer. A malformed file or a second copy of the same
trusted key cannot demonstrate an untrusted-key refusal.

```bash
python3 -IB release/rehearse.py \
  --old-policy "$OLD_POLICY" --old-downloads "$OLD_DOWNLOADS" \
  --policy "$POLICY" --downloads "$DOWNLOADS" --roots "$ROOTS" \
  --other-roots "$OTHER_ROOTS" --prefix "$NEW_PREFIX" --output "$NEW_LOGS"
```

Use new absolute paths for both output directories. Retain the original
downloads and policies. Each case records argv, hashes, monotonic timestamps,
exit status, stdout, stderr and the installed tree identity. Challenges
cover a different authority, signer revision, tool version and architecture,
a modified signature, manifest, SBOM and archive, then a real update and
rollback attempt. Every refusal must preserve the previous tree, modes,
links and CLI. Review raw verifier diagnostics before attributing a
signature failure. `OBSERVED` requires separate review and SDK launch
evidence. The independent SI05 collector times download and installation
as two foreground processes using the commands above. Keep cold and repeat
measurements, failures, memory, queue and cache records separate.

For the same release version on two independently verified builds, the
trusted controller supplies two `index.json` files in separate directories.
Each has `runId`, `sourceRevision` and `files`. Each of `manifest`,
`archive`, `sbom`, `ir`, `openapi`, `claims`, `decision`, `verdict` and
`published` maps to `{"file":"relative/path","sha256":"…"}` under `files`.
Use direct files, the canonical N01 projections, and the actual verdict
and published ELF bytes. Preserve the complete raw T14 captures separately.

```bash
python3 -IB release/compare.py "$FIRST/index.json" "$SECOND/index.json" "$NEW_REPORT"
```

The comparator verifies every hash, matches each verdict to its published
ELF and records both identities. It flags different N01 projections and
additionally reports distribution differences, excluding the release run
and attempt from manifest equivalence. Exit 3 requires review. A permitted
application ELF difference requires `--application-elf-explanation FILE`
with `indices` containing the two index SHA-256 values in order, `reviewer`,
`reason` and `evidence` as a file reference relative to that explanation.
The controller authenticates reviewer authority, independent checkouts,
projection derivation, trust inputs and actual execution.

## Local controls

```bash
python3 -IB release/test_release.py -v
PROVEN_SDK_SUPPLEMENT="$PWD/out/input/50550584193" python3 -IB release/test_release.py -v
```

The second invocation also checks the retained hosted inventory, using
empty regular files to exercise its paths and links. The retained notice
records are for revision `078ac6e43040ab4183f85c2f5946b152d1d80a09` in
that run's `sdk/origin.json`. Use the exact locks from that revision for
this historical test. A different Cargo lock must fail. To test today's
archive reader against that historical input from a newer checkout, run

```bash
set -euo pipefail
SCRATCH=$(mktemp -d)
mkdir "$SCRATCH/release"
cp release/{assemble.py,sbom.py,install.sh,test_release.py,compare.py} "$SCRATCH/release/"
git archive 078ac6e43040ab4183f85c2f5946b152d1d80a09 \
  tools/proven/Cargo.lock toolchain/pins.env toolchain/sdk/zig.env |
  tar --extract --directory "$SCRATCH" --file -
PROVEN_SDK_SUPPLEMENT="$PWD/out/input/50550584193" python3 -IB "$SCRATCH/release/test_release.py" -v
```

These offline tests
use inert fixtures, perform no signing or installation of a real SDK,
and cannot establish release acceptance.
