# Unsigned watcher commissioning

[Run 50874850794](https://github.com/hculap/Proven/actions/runs/50874850794) **failed**. The [independent review](REVIEW.md) documents a diagnostic attribution failure and every missed limit. The [public records](records.json) retain the original outcomes, identities, graph and receipt hashes, raw monotonic windows and the service PID for completed reloads. A missing window stays missing. The [previous independent review](../iteration-preflight/REVIEW.md) covers the earlier profile.

## Reader correction

The [pinned scheduler](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/crates/antt-elab/src/session/options.rs#L918-L932) can print an informational line when memory limits concurrent jobs. [The CLI](../../../tools/proven/src/action/failure/events/scheduler.rs) and [the separate observer](../../../toolchain/install-checks/proofs.py) now check that exact line at the diagnostic boundary against the actual theorem invocation. They continue to require unambiguous rejection of the application proof and no publication. The archived failure remains `BUILD_FAILURE`. The corrections require a new measurement with a new CLI and separate release review.

The [unsigned distribution](https://github.com/hculap/Proven/actions/runs/50872113723) also finished with a failed installed-purpose review. Its [installed job](https://github.com/hculap/Proven/actions/runs/50872113723/job/157028161818) returned 6. The retained purpose index (`02203d5b97b83f36a7478dc63306b0f985826b899591c2b896bedea5fee2f39d`) marks 1,329 events pending and one compiler path without a matching spawn input at `check/432`. Its observation SHA-256 is `dbcef74f657bcfcf946f5a50fdc92369c6f7ddadd239587b24d0976b4b7fb9bd`. The standalone job passed. The application ZIP contains the Hello executable with SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. These results have no release authority.

## Replay

Use the original unsigned engineering procedure and exact controller at [22865b9](https://github.com/hculap/Proven/tree/22865b93cfcd8581a2d5f2508bd8713dd71df8f7). Authenticate the two ZIPs from [the capture](https://github.com/hculap/Proven/actions/runs/50874850794) against [records.json](records.json) and the hosted API. Use the naming convention in [the earlier acquisition](../iteration-preflight/README.md). Preserve the two unpacked documents in `rehearsal-endpoint` and `rehearsal-domain` beside the ZIPs, compressed tar files and the three API files `run.json`, `jobs.json` and `artifacts.json`. Check `iteration.sha256` in each. For the completed domain capture, repeat its `audit/invocation.json` with `--resident-watcher` and the authenticated archived input locations. Retain the reader's stdout in `rehearsal-domain/run-audit-1/audit.json`. Exit 5 records the budget failure. The endpoint capture has no successful audit.

From the checkout with the reader corrections, use the captured files as data only.

```bash
python3 -IBS docs/evidence/iteration-resident/records.py "$ROOT" \
  | cmp - docs/evidence/iteration-resident/records.json
broken="$ROOT/rehearsal-endpoint/iteration/state/guest/my-api/out/p-cdcfed9dec6f6465236883d8d0ba7f1b"
python3 -IBS toolchain/install-checks/test_scheduler_note.py -v --link "$broken/build/link"
```

The offline Rust replay additionally binds the archived request paths in a private, read-only guest. [The fixture test](../../../tools/proven/src/action/failure/events/scheduler.rs) checks the source of the recorded theorem rejection. It does not amend the original report.
