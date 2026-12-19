# T11 rejection evidence

[The inventory](inventory.py) splits each alternative in [PRD §15.2](../../Proven-PRD.md#152-ci-and-strict-mode-enforcement) into its own case. Its other groups exercise protected changes, attribution, freshness for every Appendix C input class, mixed runs, conflicts and unsafe links. [The checker](check.py) reads immutable captures without executing commands. It uses Python 3.11+ and the independent [CLI test helpers](../cli/transcripts.py).

```bash
python3 -IB tests/policy/test_check.py -v
python3 -IB tests/policy/check.py --inventory
python3 -IB tests/policy/check.py "$TRUSTED_PLAN" "$CAPTURES"
```

The JSON result gives expected and actual exits, counts, case-specific diagnostics, hashes and failures. Exit 0 means the captures matched, 5 identifies case failures or missing evidence, and 6 identifies an invalid plan or unreadable suite. Archive this result, the plan, captures and checker revision together. The self-tests exercise artificial refusals only. **T11 still needs a real trusted run.**

## Trusted adapter

The following records belong to the test harness. The product keeps its own reviewed interface.

1. Work from a trusted revision outside the submitted branch. Pin a checked baseline and its actual evidence, including the legitimate upstream exclusion set. Keep both immutable. Use bounded child trials so a negative test never invokes the whole T11 suite recursively.
2. Before capture, independently select the exact edits, failure statuses and identifiable cause for each inventory key. Freeze the plan outside the candidate. Confirm that each edit realizes the inventory description. A digest only establishes which bytes were used.
3. For each case, prepare a separate isolated copy. Capture the changed files immediately before and after the edit, before any command could replace them. Use only a trusted static preflight for unreviewed content. Check the trusted revision, inputs, policy, effective graph and applicable generated references. No candidate scripts, verifier or application may run before trust review and passing preflight.
4. Observe command launches from the trusted harness. Run only the indicated stages. Always collect the failure report, diagnostics and raw logs, even after an early refusal. Keep source and evidence caches isolated from the baseline. Record the normal before/after input measurements independently.

| Inventory flow | Ordered transcript | Candidate or verifier executions |
| --- | --- | --- |
| `static` | `preflight` rejects with 3, then `report` rejects with 3 | None |
| `evidence` | `preflight` returns 0 or detects stale evidence with 3, then `report` rejects with 3 | None |
| `conflict` | `preflight` passes. For `conflict-test`, `test` rejects with 3. Both cases finish with `report` rejecting with 3. | None |
| `trial` | `preflight` passes after independent trust review. `trial` and `report` both return 4 for an identified open goal, 5 for survival or 6 for tool timeout. | Only during the reviewed trial |

Use real isolated trial failures. Keep the underlying verifier, mutation or timeout logs. Preserve the existing protected application policy. Trust review permits an isolated trial and grants no semantic approval. For unsafe links use harmless local targets outside the copied run. Archive the literal `readlink` value as bytes instead of exporting a live link.

## Adapter records

The trusted plan contains `baseline` and `cases`. Its `baseline` object records `runId`, `commit`, `policyCommit` and `files`, the relative path → lowercase SHA-256 map of the baseline evidence copied under `$CAPTURES/baseline/`. Each `cases[ID]` specifies the following.

| Field | Expected value |
| --- | --- |
| `runId`, `commit`, `status` | Controller-issued ID, actual revision and expected rejection status in the final report. |
| `changes` | Relative path → `[beforeSha256, afterSha256]` for changed files only. Use null for an absent side. A move has two entries. Use actual edited code, artifact or test input bytes. |
| `commands` | Ordered array of objects with exactly `stage`, full `argv` array, `cwd` and `envRunId` for PROVEN_RUN_ID or null. Preserve no other environment values. The last command must invoke `report --strict` with the current ID. |
| `cause` | Exact `phase`, `code` and `severity` plus a distinctive `token` in the same diagnostic's message, facts, goal, source span, property or operation. Pin these from the reviewed diagnostic catalog and fixture independently of the observed outputs. Generic failure text cannot establish the expected cause. |
| `reviewSha256` | For each trial, digest of the external trust review covering that fixture. |
| `inlineLog` | If the cause has a null logRef, supply a JSON Pointer to the complete raw log string in report.json. |

Under `$CAPTURES/ID/` save the sparse `before/` and `after/` directories, including an empty directory for an absent side. For the conflict cases, save `invocation.json` in each with just `argv` and `envRunId`. Start with both IDs equal to the issued ID and change only the environment ID. For trials retain `review.log`. For inline logs retain the raw `failure.log`.

Save `capture.json` with `case` equal to ID and an actual `commands` array. Each event includes the four planned fields and the observed fields below.

| Field | Observation |
| --- | --- |
| `fixtureSha256` | Digest of the actual case identity at invocation, as defined below. |
| `startNs`, `finishNs`, `exit` | Monotonic nanoseconds on one clock and process exit code. |
| `stdout`, `stderr`, `codeRuns` | Both complete streams and the observed count of candidate script, verifier or application launches. Count the processes behind trusted wrappers. |
| `reviewSha256` | On a trial preflight, digest of the trust review checked before proceeding. |
| `outputs` | On the final command, a path → SHA-256 map for `report.json`, `report.md`, `diagnostics.jsonl` and all diagnostic log links under `out/<runId>/`. Preserve the original files there. |

Compute the identity from measured values using the same canonical JSON encoding as [identity](check.py).

```python
record = dict(case=case_id, baseline=baseline, runId=run_id, commit=revision, changes=changes)
fixture_sha256 = hashlib.sha256(
    json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()
```

The trusted adapter remains responsible for complete command observation and isolating the fixtures. Verify the full B13 report schema, the positive baseline, actual proof and ELF provenance, and the externally required CI check separately. A transcript alone cannot establish those facts.
