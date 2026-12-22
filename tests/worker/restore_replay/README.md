# Offline comparison of the worker restore exercise

Keep the reviewed `cold_replay` and `restore_replay` readers as siblings. Use a separate read-only source store, the independently reviewed helper and immutable inputs. See [the record contract](SCHEMA.md) for all fields and byte encodings. The host requires Bash, bubblewrap, Git, Python 3.12 and zstd.

```bash
/bin/bash tests/worker/restore_replay/verify.sh \
  "$RESTORE_PINS" "$SEPARATELY_ATTESTED_SHA256" "$RESTORE_RECORDS" \
  "$COLD_PINS" "$COLD_RECORDS" "$GIT_DIRECTORY" "$HELPER" "$NEW_SCRATCH"
```

All path arguments must be direct and absolute. The final path is a fresh private directory on the scratch volume. The externally pinned restore input includes the exact original cold pins file digest. The two campaign directories each provide their own raw `run.json`, `jobs.json`, `artifacts.json`, `<job>.log` and original ZIPs. The helper is the separately reviewed directory containing `restore.py` and `proposal.json`.

## Independent checks

- Reconstruct both tracked source trees from Git objects. Check complete manifests, archived engineering source, exact workflow and restore trigger, tracked handoff documents and all externally selected metadata. The restore job must be a later distinct campaign. A skipped step, extra artifact or reused subject is fatal.
- Run the original cold reader in a separate isolated process. Require its private comparison bytes to agree with the selected handoff documents. No new handoff selector or installed cache is produced.
- Hash the restore ZIPs, compressed members, unpacked data, kit files, SDK manifests and builds. Two read-only file mounts reuse the original archive parsers. Device and inode checks bind each alias to the exact selected restore ZIP. No archived code is imported or run.
- Require the seven configured development links, each with a literal sibling name or absolute execution-root target backed by an actual `.rto` product. Check this roster separately in each campaign. Require the host lock in the stage inventory only. Reject any restore dispatch directory or compiler journal.
- Reconstruct the restore-only receipt, the prior AC and CAS inventory and the entire SDK overlay. Bind the new compiler environment, CLI, operator and registry to the measured installation and guest. Compare the seed, completed request and final observations before accepting the measured object identity aggregate.
- Invoke the tracked `restore_review.review` against inert data with the independently selected authorization digest. Compare the raw review, CLI, graph and upstream invocation records, preflight transactions, BEP events, transport, closure and every retained state file. Require exactly the cold upstream action-key mapping, corresponding disk hits, zero execution and no action service or dispatch.
- Reconstruct a fresh restored projection with `projection.reconstruct`. Compare its full contents with both the actual restored record and the original cold step map, products, logic topology, theorems and all protected proof edges. Check the final consumer's `stage.approved_cache` predicate entirely in memory using the two independent assessment digests.

Only a complete match may write `$NEW_SCRATCH/replay/draft/<assessment-sha256>.json`. A separate external issuer decides any subsequent use. No library lock is emitted. Never enroll from comparison data alone. A later installation would need a separate authority, a new complete SDK seal, a rebuilt CLI and distinct validation.

The reader checks retained evidence. It does not execute a restore, remeasure the live guest, reconstruct absent raw inode records or certify compiler correctness. The measured object-identity digest supports comparisons at the observed boundaries only. Caching supplies no new proof execution or release claim.

## Offline controls

```bash
/bin/bash tests/worker/restore_replay/controls.sh \
  "$GIT_DIRECTORY" "$HELPER" "$NEW_TEST_SCRATCH"
```

These synthetic parser controls import only a separately materialized source tree at revision `c014f16863732d1a0b626c92f6164624be145d16`. They cannot qualify a campaign. The restoration job sequence includes steps 1–11 and post-steps 22–23 as seen in the failed attempt 50969437473. That attempt timed out in cold enrollment and remains refused. The new selector is `restore-attempt.txt` containing `commission-restore-02` plus LF. The original profile and independently selected `restore-trial.txt` handoff still apply. The wrapper must use `--restore`. The reader verifies the capacity calculation, ordered measurements and unchanged restoration predicate in step 9. These are aggregate host counters and supply no latency credit.
