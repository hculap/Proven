# Signing and qualifying a Proven SDK candidate

The [tag workflow](../.github/workflows/release.yml) prepares a downloadable
**prerelease** for the [public quickstart](README.md) and [SI04 and SI05](../docs/POC-TRUST-SCOPE.md).
A successful signer job does not decide the PoC, G7, G8, G9, T13 or T14.
This procedure records evidence only for the exact submitted revision, SDK,
observations and approvals. No source file or test grants release authority.

## Operator prerequisites

* Authenticate the source and ownership of [hculap/Proven](https://github.com/hculap/Proven)
  independently. Require protected release tag creation, an immutable reviewed
  source revision and release workflow, and external write controls on repository
  variables. Check actual repository rules and actor permissions. Retain the
  results. The only submitted event is a new `sdk-vVERSION-rSEQUENCE` tag from
  `hculap` in this repository. A fork, branch push or changed tag is out of scope.
* Authenticate the exact release source, reviewed signer, workflow pins, installer,
  downloader, notices, license terms and deliberately exported public data. Record
  the responsible reviewer's decision and source identification outside the
  candidate as `review-source.txt`. Keep private supporting evidence private.
  The public plan contains its digest and a reviewer identifier. Require successful
  [preflight](../toolchain/distribution/README.md) and independent review of
  the pinned compiler, library, checker and build inputs before submission.
* Ensure the repository supports public [GitHub attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
  and release uploads. Grant the signer short-lived OIDC and attestations write
  rights and the separate publisher contents write rights. All other jobs need
  read access only. No signing key, PAT or GH credential belongs in an application,
  release variable, CLI argument, observation or proof transcript.
* Use a clean, trusted Linux operator checkout at the planned revision. Use
  absolute physical directories outside it, sufficient working space for two
  complete downloads and expanded captures, Python 3.12, Git, Bash, jq, zstd,
  GNU coreutils and a trusted current GitHub CLI. Only the local workflow
  structure tests use PyYAML. These are operator tools. See the [user install
  prerequisites](README.md#install-from-a-trusted-release-notice) separately.
  Build and observation workers are fresh Ubuntu 24.04 GitHub-hosted x86-64-v3
  machines. The workflow retains raw logs on failure.

## Separate release plan for each version

Use `0.1.0` and sequence `1` for the first candidate if approved. Prepare an
actual product version change for the next candidate, for example `0.1.1` and
sequence `2`, including the `proven` entries in `tools/proven/Cargo.toml` and
`tools/proven/Cargo.lock`. Verify locked offline builds and repeat the source
and preflight reviews. Reusing the same version cannot exercise an upgrade.
The operator reserves a fresh sequence and tag for each submission. Preserve
failed attempts and never overwrite tags or release assets.

Obtain the independent reviewer identifier, review bytes, intended revision
and version, sequence and a new private workspace `TRUST`. For the first
candidate leave `PREVIOUS` unset. For an update use an authenticated copy
of the previous published version's `policy.json` as `PREVIOUS`. Retain the
actual previous release and install records. This previous profile includes
its original source and signer. Both imports use current public roots.

```bash
set -euo pipefail
umask 077
test "$(git rev-parse HEAD)" = "$REVISION"
test -z "$(git status --porcelain)"
test -s "$TRUST/review-source.txt"
gh attestation trusted-root > "$TRUST/trusted_root.jsonl"
gh version > "$TRUST/gh-version.txt"
if [[ -n ${PREVIOUS:-} ]]; then
    cp -- "$PREVIOUS" "$TRUST/previous-input.json"
else
    printf 'null\n' > "$TRUST/previous-input.json"
fi
proven_release_digest() { sha256sum < "$1" | cut -d' ' -f1; }
jq -cnSj --arg version "$VERSION" --arg revision "$REVISION" \
  --argjson seq "$SEQUENCE" --arg reviewer "$REVIEWER" \
  --arg workflow "$(proven_release_digest .github/workflows/release.yml)" \
  --arg roots "$(proven_release_digest "$TRUST/trusted_root.jsonl")" \
  --arg review "$(proven_release_digest "$TRUST/review-source.txt")" \
  --slurpfile earlier "$TRUST/previous-input.json" '
    if ($earlier|length)!=1 then error("ambiguous prior policy") else
    {format:"proven.release.plan.v1",intent:"candidate",version:$version,
     sequence:$seq,revision:$revision,workflowSha256:$workflow,
     trustedRootSha256:$roots,reviewer:$reviewer,reviewSha256:$review,
     previousPolicy:$earlier[0]} end' > "$TRUST/plan.json"
sha256sum "$TRUST/plan.json"
```

The compact plan has no trailing LF. Register its exact nonsecret bytes as
the protected repository variable `PROVEN_RELEASE_PLAN` only after the external
decision. The repository owner controls creation of the independently protected
tag at `REVISION`. Any change to the revision, plan, approval, tag or public
roots requires a new review. A failed or interrupted signer or publication
requires inspecting the actual attestation and draft state before acting.
Never retarget a tag, erase an attempt, edit a digest to match a download or
substitute a branch build.

[trust.py](../toolchain/release/trust.py) refreshes and checks the public
trust material from the workflow. It derives the verification policy from
the independently reviewed source locks and version, checking the repository,
workflow, actor and ref. The authenticated release notice independently supplies
the scripts, reviewed verification policy, fresh roots, their digests, version,
sequence, tag, reviewed source and signer identity via the [trusted channel](README.md#operator-trust-inputs).
The downloaded SDK cannot define this policy. For a later import, refresh roots
and independently review and rebind the root digest in the authorized profile.
Follow [GitHub's offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline).

## What the hosted jobs establish

| Jobs | Required evidence |
| --- | --- |
| `authorize` | `anchor-ATTEMPT` holds the externally bound plan digest, source review digest, tool hashes, independently pinned public roots and profiles. The genuine distinct private GitHub authority row is reserved for the untrusted-key control. |
| `build`, `repeat` | Each imports the measured upstream products on its own hosted VM, stages the complete SDK and compiles the sealed native CLI in an isolated offline guest. `compiler-JOB-ATTEMPT` contains logs, Rust events, argv and step measurements. `payload-JOB-ATTEMPT` carries immutable release files, lock and lane identity for comparison. |
| `compare` | [products.py](../toolchain/release/products.py) independently hashes the concatenated part streams, manifests, SBOM, SDK locks, compiler, preparation binary, CLI and guest identities. It requires separate runner boot IDs. `review-ATTEMPT` keeps both receipts including time differences. Only the matching manifest goes to `subject-ATTEMPT`. |
| `sign` | No checkout, compiler or test code runs here. After checking authorization, hash, release tag, source, run and subject, the [pinned action](https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/action.yml) attests that single manifest. `bundle-ATTEMPT` preserves the detached, timestamped public SLSA bundle. |
| `authenticate`, `publish` | A fresh offline verifier uses the trusted operator installer and records its result in `signature-check-ATTEMPT`. The separate publisher checks the tag and all five uploaded [asset digests](https://docs.github.com/en/rest/releases/assets) on the draft before making it a prerelease. It preserves draft and published metadata in `publication-ATTEMPT`. |
| `installed`, `second` | Each downloads all five files anonymously from the actual publication, checks and installs the signed package into an empty prefix, then runs the [independent SDK observer](../tests/sdk/README.md) without credentials. Both build receipts and the two installation observations remain distinct. |
| `standalone`, `replay` | Separate guests receive only the respective exported checked application and its expected hash for execution. Neither guest receives the SDK. |
| `timing` | Separate transfer, installation and [developer workflow timing](../toolchain/install-checks/README.md#time-the-developer-workflow) from another clean worker, including the deliberate proof failure and repair. |
| `update` | Only for a later version. The offline [update rehearsal](rehearse.py) independently installs the prior version, tries refused replacements, installs the new version and attempts rollback. Preserve original diagnostics, modes, links, tree hashes and verification records from both generations. |

Each observation keeps `observation-JOB-ATTEMPT`. An unclassified executable
leaves the raw observer at exit 6 with `NEEDS_PURPOSE_REVIEW` and a failed job.
The standalone follow-up can observe a complete export even while purpose review
is pending. Preserve that failure. No failed command or incomplete collection
becomes successful through review. Release jobs are distinct from protected PR
checks.

## Replay on the trusted operator checkout

The [read-only hosted procedure](QUALIFICATION.md) uses two operator
submissions when a local operator lacks the space for both public copies.
It preserves the original inventory and review checks below.

Use the original authenticated source and Bash. Set `RUN` and `ATTEMPT`
to the reviewed GitHub tag workflow and attempt. Set `INPUT` and `ROOT`
to new absolute paths with existing private parents outside the checkout.
The connected collector only reads the authenticated GitHub API. Never
provide its credentials to the SDK, a guest, an agent or the replay tools.
The release archive and the complete two copies of observations can exceed
the space of a small worker. Reserve space before transferring.

```bash
set -euo pipefail
umask 077
mkdir "$INPUT"
cp -- "$TRUST"/{plan.json,review-source.txt} "$INPUT"
endpoint="repos/hculap/Proven/actions/runs/$RUN"
gh api "$endpoint/attempts/$ATTEMPT" > "$INPUT/run.json"
gh api "$endpoint/attempts/$ATTEMPT/jobs?per_page=100" > "$INPUT/jobs.json"
gh api "$endpoint/artifacts?per_page=100" > "$INPUT/artifacts.json"
python3 -IB toolchain/release/collect.py --input "$INPUT" \
  --run "$RUN" --attempt "$ATTEMPT" > "$INPUT/requested.tsv"
while IFS=$'\t' read -r artifact digest size name; do
    file="$INPUT/$artifact.zip"
    gh api "repos/hculap/Proven/actions/artifacts/$artifact/zip" > "$file"
    test "$(stat -c '%s' "$file")" = "$size"
    printf '%s  %s\n' "$digest" "$file" | sha256sum --strict -c
done < "$INPUT/requested.tsv"
python3 -IB toolchain/release/collect.py --input "$INPUT" \
  --run "$RUN" --attempt "$ATTEMPT" --out "$ROOT"
```

The [collector](../toolchain/release/collect.py) expects complete single
responses with their original `total_count`. If the endpoint is paged,
authenticate and combine all pages keeping every job or artifact exactly
once. Keep the originals and job logs separately. Inspect owner and caller
identities, tag and workflow, all reported failures, publication and reviewer
provenance externally. Verify the actual release assets from a fresh public
download and keep both copies. Use the reviewed values of `VERSION` and
`SEQUENCE`.

```bash
set -euo pipefail
for folder in first second; do
    release/download.sh "sdk-v$VERSION-r$SEQUENCE" "$VERSION" "$SEQUENCE" \
      "$ROOT/$folder/assets" > "$ROOT/$folder/download-replay.log"
done
python3 -IB toolchain/release/review.py --root "$ROOT"
sha256sum "$ROOT/inventory.json"
```

The [review tool](../toolchain/release/review.py) rechecks authorization,
transport, original checksum inventories, build logs, job and VM separation,
signature results and the two public asset records. On updates it rechecks
[every refusal](../toolchain/release/updates.py) against both signed profiles,
diagnostics and the complete installed tree snapshots. Its first invocation
writes `inventory.json` without claiming approval.

The independent reviewer checks this material against the authenticated
inputs. Inspect the actual attestation, trusted roots and signature errors
before accepting an authority or signature rejection. Ensure there was no
publication or use of an unauthenticated package. Check any unresolved
[process purposes](../tests/sdk/observer/README.md#purpose-review)
against the Rust source, kernel events, command boundaries and recorded SDK.
Use `first/installed/evidence/purpose/` and `second/installed/evidence/purpose/`
as indexes only. Preserve separate decisions for each job that needs them.
A real delegation, unclassified executable or incomplete record prevents
acceptance.

For an affirmative review preserve the actual basis in `ROOT/review.txt`,
the separate process reviews and a reviewer-authored `ROOT/review.json`
using these fields. Authenticate the reviewer and file digest independently
of this workspace. The replay tool cannot establish a person's authority.

| Field | Meaning |
| --- | --- |
| `format` | `proven.release.review.v1` |
| `reviewer`, `decision` | Actual reviewer and the explicit value `APPROVE` for this candidate evidence only |
| `inventorySha256`, `evidenceSha256` | Exact SHA-256 values for `inventory.json` and `review.txt` |
| `purpose` | Map each applicable job name to its decision digest. Files are `first/reviews/{installed,standalone}.json` and `second/reviews/{second,replay}.json`. Omit jobs with no unresolved events. |
| `applicationDifference` | Optional digest of `applicationDifference.json` under `ROOT`. Only a documented [application ELF difference](README.md#independent-observations) with the two exact index hashes, reviewer, reason and evidence can be admitted. |

```bash
python3 -IB toolchain/release/review.py --root "$ROOT" \
  --review-sha256 "$REVIEW_SHA256"
```

The second invocation runs the original independent observer audits and
the typed claim, execution, mutation, timing and comparison checks. Keep
both directories' `audit-result.json`, `ledger.json`, `comparison.json`,
`comparison/differences.json` under the root, `first/timings.json`, raw
sources and logs, release identities, failed submissions and
`qualification.json`. Job identity, approval and publication remain tied
to one attempt. Compare the separate VM boot digests and check that
each installed session references its own builder.

Exit 0 in this second invocation means `CANDIDATE_CROSS_CHECKED`. Exit 3
with `NO_UPDATE_YET` keeps SI04 open on the first release. Exit 6
requires investigation. Preserve the partial observations and repeat in
a fresh workspace after resolving any gap. A completed check still needs
the release operator to record the actual trust-channel publication,
assumptions, SI results and evidence in both reports and the acceptance
ledger. Cold and warm samples, bootstrap, queue, refusals and cache use
remain separate. Keep T14 and the application trials independent.

## Local controls

```bash
python3 -IB toolchain/release/test_release.py -v
python3 -IB toolchain/install-checks/test_audit.py -v
python3 -IB release/test_release.py -v
```

Supply `PROVEN_CANDIDATE_CONTROLS` pointing to a separately authenticated
unpacked build directory containing `evidence/`, `PROVEN_BUILD_PIN` over
`evidence/distribution/result.json`, `PROVEN_FRESH_ROOTS` and
`PROVEN_ROOTS_PIN` to additionally check real Rust build transcripts and
the root separation using the same dependency locks. These controls
perform no signing, publication or SDK execution.
