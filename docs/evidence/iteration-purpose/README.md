# Offline diagnostic purpose review

This observer examines one narrowly defined case in the installed Hello exercise. The unfiltered cold `check` launches `//app:hello.dev` followed by `//app:hello.tests.dev`. A post-build compiler execution for the second launcher lacks a matching compiler input in its own Bazel execution log.

A successful reconstruction deliberately exits **6**. It preserves the original gap and pending list. No output is a decision file for the SDK observer. See [the assessment](REVIEW.md) for what the evidence supports.

## Inputs and boundaries

Use the trusted observer files in this directory and the exact enrolled subject in a separate read-only location. Keep SDK and capture data out of the Python import path. The launcher uses Bash, Bubblewrap, GNU core utilities, Python with the standard library and the system Zstandard decoder. It runs offline with a cleared environment, private namespaces, resource limits and a read-only subject. It executes no compiler, launcher, application, script from the capture, Bazel or checkout tool. It reads Bazel as a ZIP and streams the uploaded evidence archive without extracting it.

Set the following shell variables from independently checked locations and public transfer metadata.

| Variable | Required content |
| --- | --- |
| `SUBJECT` | One distribution run with `run.json`, `jobs.json`, `artifacts.json`, `installed.zip`, `installed.tar.zst`, `installed/checksums.txt`, the complete `installed/evidence/` tree, original `purpose-review/index/purpose-index.json` and a clean `controller/` at the recorded revision. |
| `RATTLE` | Reviewed upstream Rattle checkout containing `bazel/` and `compiler/`. Its rule inputs and trial implementation must match the installed SDK lock and the reviewed profile. |
| `BAZEL_DATA` | Byte-identical pinned Bazel self-extractor supplied as data. It need not have executable permissions. |
| `ENROLLMENT` | Separately verified subject file in the format of [current.json](current.json), [analog.json](analog.json) or [holdout.json](holdout.json). |
| `ENROLLMENT_SHA256` | Trusted digest of that enrollment supplied separately. The [report](REVIEW.md) lists the reproduction pins for these observations. |
| `OUT` | Private output directory outside every input. |

An empty supplied directory, missing record, crossed subject, changed trace, different launcher profile or mismatched digest cannot yield corroboration. Keep the enrollment and observer code under independent review. Reading a digest from an unverified enrollment or from new subject bytes alone cannot authenticate them.

## Reproduce from the raw records

Run from the observer directory after authenticating the supplied code inventory. The captures stay unchanged. Use distinct output directories for each subject.

```bash
set -eu
umask 077
sha256sum --check OBSERVER.sha256
mkdir -p -- "$OUT"
status=0
/bin/bash offline.sh "$SUBJECT" "$RATTLE" "$BAZEL_DATA" \
  "$ENROLLMENT" "$ENROLLMENT_SHA256" review > "$OUT/review.json" || status=$?
test "$status" -eq 6
/bin/bash offline.sh "$SUBJECT" "$RATTLE" "$BAZEL_DATA" \
  "$ENROLLMENT" "$ENROLLMENT_SHA256" test > "$OUT/test.json"
```

Compare outputs byte for byte with the corresponding `review-*.json` and `test-*.json` here. The test record includes the SHA-256 of the parsed review object encoded as sorted, compact UTF-8 JSON. That value is deliberately distinct from the digest of the formatted file in `SHA256SUMS`.

| Invocation | Expected outcome |
| --- | --- |
| `review` on an enrolled capture | Exit `6`, finding `CONSISTENT_WITH_NATIVE_TRIAL`, original `UNREVIEWED`, no decisions or credit. |
| `test` on an enrolled capture | Exit `0` only when the positive reconstruction succeeds and each in-memory change refuses with the expected reason. This tests the supplement. |
| `review` with the current enrollment and the analog enrollment digest | Exit `2`, `enrollment-hash`. See [cross-enrollment.json](cross-enrollment.json). |
| `review` with the analog subject and the current enrollment and its correct digest | Exit `2`, `run-identity`. See [cross-run.json](cross-run.json). |
| Malformed or incomplete material | A refusal or launcher failure. Treat any missing or unexpected output as unresolved. |

The full lists of per-control expected and observed refusals are in [test-current.json](test-current.json), [test-analog.json](test-analog.json) and [test-holdout.json](test-holdout.json). The suite deliberately exercises inner checks on changed copies after the positive archive verification. This avoids every negative stopping at the outer transfer hash. It preserves each original capture. The two crossed CLI calls exercise the outer boundary separately.

## Review sequence

1. [origin.py](origin.py) binds transfer, receipt, controller files, bootstrap and SDK locks, installed image references, embedded tools and the reviewed rule and compiler sources.
2. [ancestry.py](ancestry.py) independently decodes inherited Linux perf task metadata, propagates fork and re-exec ancestry, joins the first executable mappings to the catalog and compares both preserved observer views.
3. [roster.py](roster.py) re-derives Bazel roots, command windows, spawn summaries, expected locations and the exact pending roster. It refuses uncovered records and any different gap.
4. [trial.py](trial.py) checks caller, fresh project and generated snapshots, authority files, preflight receipt integrity, the cold trial record and the entire diagnostic process subtree.
5. [launcher.py](launcher.py) checks graph dependencies, reconstructs the executable scripts as text and compares the complete measured runfiles, including current source and all compiler and library inputs.
6. [commands.py](commands.py) checks workspace files, graph and restore commands, the cold library projection, BEP targets, exact launch requests, process summaries, stdout and stderr. It permits only the reviewed command profile. Normalization of the structured command keeps flags, permits observed path and invocation substitutions after binding them, checks variable startup timing fields and preserves option order within each Bazel rc section.
7. [diagnostic.py](diagnostic.py) emits bounded technical observations. [controls.py](controls.py) verifies failure modes separately. Neither can amend an existing decision.

## Enrollment of another SDK

Use a distinct externally checked enrollment for every run and attempt. Verify the repository, revision, artifact and checkout against a trusted source. Independently validate the release receipt and exact SDK, compiler, upstream revision, CLI, Bazel, controller sources, original purpose index and baseline input records before pinning an enrollment. All `*Sha256` fields use SHA-256. File hashes cover exact bytes. Object hashes use sorted compact UTF-8 JSON with no trailing newline.

| Enrollment fields | Reproducible binding |
| --- | --- |
| `installedSha256`, `indexSha256`, `buildReceiptSha256` | Bytes of the uploaded installed ZIP, original purpose index and installed `build.json`. |
| `sdkArchiveSha256`, `sdkLockSha256`, `cliSha256`, `compilerSha256`, `bazelSha256` | Externally verified release identities cross-checked against the receipt and installed locks. The portable SDK archive is represented by its recorded identity in this supplement. |
| `controllerSourcesSha256`, `sourceBlobsSha256` | Object hashes of `controller.json.sources` and the index's `source.sourceBlobs`. Each named source file is separately rehashed. |
| `checkInputsSha256`, `checkWorldSha256`, `trialInputsSha256` | Object hashes of the check step's `inputs`, the associated run's `state.json.inputs` and its `check/link/inputs.json`. |

The observer locates the command and gap by content within the enrolled session. It never uses a previous run's PID, inode, event ordinal or authority. A different target, warmed trial, unsupported job profile, source implementation, graph, dependency projection, command format or process sequence needs its own review. Do not copy the changed material into the allowlist to obtain a passing reconstruction.

