# Offline review of an unsigned cold worker commission

The host reader reconstructs one complete GitHub Actions commission using an independently trusted commit and externally authenticated downloads. It can write two private, content-addressed **drafts**. It has no network, signing or publishing step. It never writes a restoration selector, installs a cache, runs application code or executes a captured file.

## Reviewed campaign

The active selector requires commit `f4141c99d6da3134025b87488465a64ce53b9727` and the complete tracked source manifest with SHA-256 `0709082675d645a7bb5330932a42ba9756fb3f0f81802cc04cb9cdf0a54804bf`. The command, resource wrapper and attempt marker digests are fixed in `bound.py`. The exact engineering roster is independently pinned in `origin.py` using the workflow file list with `engineering/` prefixes and the same SHA-256 manifest format as the tracked tree. The two earlier Git trees in `origin.py` serve historical controls only. They cannot pass the current campaign selector.

This version verifies the retained step-nine command and the recorded system snapshots against the workflow and resource wrapper. It checks the declared additional swap against the SDK byte count with the wrapper's ceiling and two-GiB allowance. It also checks the lower bound from `toolchain/swap.sh`, accounting for both swap headers. It checks the observed memory, aggregate pressure and free-space values within the hosted time window. It does not activate swap, observe scheduler priority directly or infer a cause for any prior runner failure.

## Inputs

Use a reviewed copy of this reader on Linux with Bash, bubblewrap, Git, Python 3.12 and zstd. Provide immutable, direct absolute paths. Use a new directory on a private scratch volume for `$SCRATCH`. Its parent must exist. Keep the Git store independent of the capture. The trusted helper directory contains the separately reviewed `restore.py` and `proposal.json`. Their exact SHA-256 values are fixed in `replay.py`.

```bash
/bin/bash tests/worker/cold_replay/verify.sh \
  "$PINS" "$EXTERNAL_SHA256" "$RECORDS" "$GIT_DIRECTORY" "$HELPER" "$SCRATCH"
```

The external reviewer validates the repository, workflow, completed job, attempt, source revision, archived run metadata and artifact digests through an independent channel. The reviewer supplies the SHA-256 of the entire pins file separately. A digest calculated from untrusted local inputs alone cannot establish provenance.

The pins file is a single UTF-8 JSON object with exactly these fields. All digest values are 64 lowercase hex characters with no algorithm prefix. All IDs are positive integers.

| Field | Required source |
| --- | --- |
| `format` | `proven.cold-replay-input.v1` |
| `run`, `job`, `attempt` | Run ID and sole commission job ID from the authenticated Actions records, first attempt only |
| `revision` | The externally reviewed 40-character Git commit |
| `sourcesSha256` | Raw `iteration/evidence/builder/proven.sha256`, independently recomputed from every tracked blob |
| `inventorySha256` | Raw `iteration.sha256`, matched to the job log and all audit members |
| `runSha256`, `jobsSha256`, `artifactsSha256`, `jobLogSha256` | Raw `run.json`, `jobs.json`, `artifacts.json`, `<job>.log` under `$RECORDS` |
| `kit`, `cold`, `commission` | Exact objects with `id`, `name`, `zipSha256`, `tarSha256` for each corresponding artifact |

The expected names are `worker-kit-1`, `worker-cold-1` and `worker-commission-1`. Their local files are `worker-kit.zip`, `worker-cold.zip` and `worker-commission.zip`. Each ZIP has one stored member, respectively `kit.tar.zst`, `library.tar.zst` and `iteration.tar.zst`. The ZIP digest covers the entire Actions download. The TAR digest covers the compressed member. Pre-extracted trees are unused in normal replay.

## Checks and boundaries

1. Check the pinned envelope, exact workflow and ordered successful job steps. Match job-log outputs with the three archive IDs, sizes, nested hashes, original SDK download and audit inventory.
2. Materialize a new checkout from `git ls-tree` and `git cat-file --batch`. Recheck every tracked byte against the externally pinned source manifest before importing any controller module. Compare the archived manifest and every retained engineering file to this checkout. Include the active resource wrapper, attempt marker and workflow in the exact engineering roster. Archived engineering source is hashed only.
3. Reconcile the original SDK receipt, the installed package preflight, all build commands and environments, Cargo outputs, ELF identities and CLI seal with the separate kit. Derive the new registry using the original image, unchanged policy list and externally selected revision. Reconstruct the entire SDK lock including the exact worker overlay and reject any restoration entries.
4. Invoke `commission_review.review()` from the measured checkout on the inert extracted evidence. Require canonical byte equality to the archived review. Bind the installed invocation clocks, fresh generation, consumed preflight requests, final project state, graph followed by upstream, exact native receipts, dispatch, observed images, Bazel action keys and products. Check the seven configured `.rts` links against the literal `readlink` values and direct `.rto` products. Retain the host lock only as a file stage. Require a global set of distinct sandbox numbers and disjoint closed intervals for each directory identity. Reject residual control sockets and unrelated state.
5. Use the pinned restore verifier's data-only routines to replay the cold projection and compare every generated projection file in fresh scratch. Check all AC and CAS paths, canonical USTAR layout, member contents, counts and linkage to the archived command and products. Stream the cache without installing it. AC bodies are hash-bound as opaque bytes. The controller does not execute Bazel or use a cache hit as a proof.

The independent observation is limited to the retained records, trusted controller and supplied provenance. It cannot retroactively attest unobserved processes, reconstruct missing inputs, remeasure the entire original package or establish independent reproducibility of the host binaries. A changed workflow or command contract requires separate review. Cold and restoration modules can coexist in the source tree. Only the exact cold profile is eligible here.

## Outputs

On success, `$SCRATCH/replay/drafts` contains only the two digest-named JSON files. The first is a `proven.cold-replay.v1` assessment with `result` equal to `MATCH`. The second is a proposed `proven.worker-restore-authorization.v1` document committing to the first file by `assessmentSha256`. Both have `signed` and `releaseCredit` set to false. All shared subject fields must match. Canonical encoding uses compact sorted UTF-8 JSON and one terminal LF. The computed review and regenerated projection remain separately available for comparison. `$SCRATCH/replay/checked-lifetimes.json` preserves the raw interval boundaries and gaps by directory identity. `closedNs` follows the acknowledgment and broker shutdown. A reused directory is eligible only after the previous closed interval ends. These records do not establish how the filesystem moved or erased the directory. No grant follows from local replay.

An error is fatal. Partial comparison files may remain in private scratch. Never treat a partial directory as a result. A new review requires a fresh scratch directory.

## Controls

Use the failed original run `50947738219` with its raw metadata and archive ZIPs. The checker-only fixture also needs its pre-extracted final application `state.json` in the archive's original relative location under `worker-commission/`. The fixture rehashes that file against the original ZIP inventory before use.

```bash
/bin/bash tests/worker/cold_replay/controls.sh \
  "$FAILED_RECORDS" "$GIT_DIRECTORY" "$HELPER" "$NEW_TEST_SCRATCH"
```

The controls first import the selected current reviewer from a separate fresh Git tree, check source and wrapper retention, alias membership, lock stages and closed lifetimes, and exercise the resource transcript parser on synthetic data. They then confirm the original refusal in its own historical source environment and exercise lower-level envelope, archive, source, assembly, state and draft-schema checks. Synthetic inputs are confined to parser controls. No test creates a selector or emits a qualified assessment.
