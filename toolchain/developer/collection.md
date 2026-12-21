# Acquiring developer evidence

Run `collect.py` from a reviewed operator checkout with the measured
commits in its local Git object store. The inputs come from the operator's
pre-run records, independently of the downloaded evidence. The collector
uses Python 3.12, Git, GitHub CLI and zstd on Linux. It uses read-only API
requests to `hculap/Proven`. It never checks out a measured revision,
executes downloaded code or issues an approval.

## Engineering pilots

Each pilot has a quick archive and a separate full archive. The quick
capture is useful for failures and timing investigation. Use the full
capture for project, input, cache and original installation data. Both
are excluded from acceptance, even if a GitHub job succeeds.

The following arguments identify the first check pilot. Repeat the command
with `--lane full` and a separate output directory for the other capture.
Choose an absolute `EVIDENCE` directory on the operator's data volume.

```sh
python3 -IBS toolchain/developer/collect.py \
  --run 50786531189 --job 156725909996 --lane quick --out "$EVIDENCE/50786531189/quick" \
  --control e7eaad6433590fd31f756608201f65fc1c849d37 \
  --workflow-sha256 d2be59b3c8e897011027c6b715017a017e152eca242e98d997585c522341513d \
  --request-sha256 6095ca8b54ef93a508b9493e19e6ebc881873cc7e5d787df3ccc0bdb2d158d85
```

The request digest here covers the committed `toolchain/developer/pilot.txt`
including its line feed. The workflow digest covers the exact committed
`.github/workflows/developer-pilot.yml` at the measured commit.

## Signed developer suites

Obtain each job ID from the four-job attempt roster. Supply the immutable
controller commit and the separate last-parent source from the approved
assignment. The latter is the operator source. The SDK revision comes from
the independently pinned signed descriptor. The request SHA-256 covers
the exact committed `toolchain/developer/request.json` bytes. The SDK
SHA-256 covers the canonical signed descriptor including its final LF.
The signed workflow is `.github/workflows/developer.yml`.

```sh
python3 -IBS toolchain/developer/collect.py \
  --run "$RUN" --job "$JOB" --lane "$SUITE" --out "$EVIDENCE/$RUN/$SUITE" \
  --control "$CONTROL" --source "$SOURCE" \
  --workflow-sha256 "$WORKFLOW_SHA256" \
  --request-sha256 "$REQUEST_SHA256" --sdk-sha256 "$SDK_SHA256"
```

Run this separately for `checks`, `dev`, `background` and `strict`.
All four results and the overall run status matter. The reader checks
the sole request overlay, required source and SDK file identities, suite
selection, original worker, push, actor, branch, run attempt, step order
and selected artifact identity. Every captured input list is reproduced
from local Git blobs. Reconcile all signed outputs separately against
the original SDK, action evidence and developer requirements. A transport
receipt alone cannot establish a valid proof, satisfy a timing budget or
authorize a release.

## Custody and failure handling

Supply `--out` with a fresh absolute directory on a data volume. Keep the
originals and use a different directory for any new acquisition.

* Exit 0 means the selected worker succeeded and its capture was
  authenticated. Exit 5 means a failed worker's capture was authenticated.
  Inspect both `jobConclusion` and `runConclusion` in `authenticated.json`.
* Exit 6 means the acquisition or trust checks failed. Preserve
  `failure.json` and all partial data for diagnosis. Invalid command or
  workspace arguments may fail before any file is written.
* `metadata/` and `after/` contain the original API snapshots around the
  transfer. Keep these records private. The top-level ZIP and `raw/` tar
  remain intact. Trust only a complete `checked/` directory linked to
  `authenticated.json` and corroborated by the independent input pins.
  Inspect data without running anything from the capture.

The reader admits one ZIP member and one sorted GNU tar inventory.
It checks SHA-256 and length before opening the ZIP. It rejects links,
special or sparse entries, aliases, traversal, extra records, duplicate
names and missing or mixed checksum rows. Capture limits are 2 GiB for
the ZIP, its inner member and each individual file, 24 GiB of expanded
file data, 200,000 files, a 64 MiB checksum list, 3,072 bytes per path
and a 256 MiB zstd window. It reserves 512 MiB of free space. Extracted
files receive no execution permission.

The measured guest uses only synthetic inputs. Optional checker evidence
must carry a closed disposition and retired numeric request and nonce.
The reader checks the named files against the final disposition. Background
job evidence must be terminal with a null worker challenge. The historical
fourth pilot can also contain a pointer consisting only of a public job ID.
No live worker challenge, reservation store or operator credentials belong
in these archives.

Run the reader's offline tests with
`python3 -IBS toolchain/developer/collect_tests.py -v`.
