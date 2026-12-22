# Unsigned restoration comparison

All JSON objects below have exact key sets. Every digest (including each kit member value) is 64 lowercase hex characters, and each Git revision is 40 lowercase hex characters. IDs and counts are JSON integers. Documents use UTF-8 compact sorted JSON with one terminal LF. The external digest of a pins file covers its exact bytes. Independent issuer review and any subsequent installation are outside this reader.

## `proven.restore-replay-input.v1`

The restore pins object contains exactly these fields.

- `format` equals `proven.restore-replay-input.v1`.
- `run`, `job`, `workflowId`, `attempt` and `revision` identify the separately authenticated restoration, first attempt only. The reviewed restoration workflow ID is `463374870` from the original hosted metadata for 50969437473.
- `runSha256`, `jobsSha256`, `artifactsSha256` and `jobLogSha256` cover raw `run.json`, `jobs.json`, `artifacts.json` and `<job>.log`.
- `sourcesSha256` and `inventorySha256` cover raw `builder/proven.sha256` and `iteration.sha256`.
- `coldPinsSha256`, `coldAssessmentSha256` and `authorizationSha256` cover the original cold campaign pins, independent cold assessment and separately selected restore-only handoff proposal.
- `kit` and `restore` each contain exactly `id`, `name`, `zipSha256`, `tarSha256`. Their names are `worker-restoration-kit-1` and `worker-restore-1`. The two ZIP files are `worker-restoration-kit.zip` and `worker-restore.zip`. Each inner digest covers the original compressed TAR member.

## `proven.restore-replay.v1`

Copy every input field except `format` into the assessment. Add only the fields in this table.

| Fields | Exact values |
| --- | --- |
| `format`, `result`, `signed`, `releaseCredit` | `proven.restore-replay.v1`, `MATCH`, false, false |
| `repository`, `workflow` | `hculap/Proven`, `.github/workflows/worker-restore.yml` |
| `coldRun`, `coldRevision` | Original approved cold run ID and source commit |
| `rawColdReceiptSha256`, `restoreComparisonSha256` | Raw cold `commission-cold.json`, raw new `restoration.json` |
| `reviewSha256`, `restoreInputSha256` | Raw new `restore-review.json`, `worker-restore.json` |
| `workerSha256`, `compilerSha256`, `engineSha256` | Component lock bytes, static action client and worker engine |
| `cacheSha256`, `cacheManifestSha256` | Original cold `library.tar.zst`, raw cold `worker-cache.json` |
| `upstreamProjectionSha256`, `librarySha256` | Common verified step-map and protected library digests |
| `coldProjectionSha256`, `projectionSha256` | Raw `expected-projection.json` and raw `restored/projection.json` |
| `graphSha256`, `commandSha256`, `spawnsSha256` | New `program.json`, upstream `command.json` and `spawns.json` |
| `restored`, `executed` | 56, 0 under the upstream-only action roster |
| `checks` | The exact nested object defined below |

The `checks` object contains these fields only.

- `externalPinsSha256`, `readerSha256`, `coldReaderSha256`, `workflowSha256`, `restoreReviewSourceSha256` bind the campaign, both reader closures and trusted workflow and observer source.
- `trackedFiles`, `evidenceFiles`, `stateFiles`, `cacheFiles`, `proofEdges`, `theorems` are integer counts.
- `assemblySha256`, `sdkLockSha256`, `cliSha256`, `operatorSha256`, `planSha256`, `guestCommandSha256`, `cliCommandSha256`, `graphCommandSha256`, `graphEventsSha256`, `upstreamEventsSha256`, `shutdownSha256` bind raw records and kit binaries.
- `kitMembers` maps exactly `SHA256SUMS`, `assembly.json`, `proven`, `proven-prepare`, `sdk.lock.json`, `worker-components.json` to their raw SHA-256 values.
- `cacheActionsSha256`, `productsSha256`, `objectsSha256` bind the canonical action-key map, common product map and measured file-identity aggregate. Canonical inner digests exclude the terminal LF.
- `seededSha256`, `observedSha256`, `cacheFinalSha256`, `sdkInventorySha256`, `nativeInventorySha256` bind raw `result/seeded.json`, `result/commission/observed.json`, `result/cache-final.json`, `before.json` (equal to `after.json`) and `native-inventory.json`.

A separate final `proven.worker-library.v1` proposal uses `coldReceiptSha256 = coldAssessmentSha256` and `restoreReceiptSha256 = SHA256(raw independent restore assessment including LF)`. Its other identity fields must equal the corresponding top-level assessment fields and its five protected projections must be byte-equivalent under both canonical library encodings. Neither assessment embeds a future library lock digest. No positive comparison can issue that authority.
