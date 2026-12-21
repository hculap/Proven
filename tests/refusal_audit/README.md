# Offline N05 refusal audit

Run this supplemental check after the existing T11 transcript review of a **base** qualification. It imports no Proven code, runs no captured command and extracts no member. It needs Python 3.11 or later and `/usr/bin/zstd`.

Use the authenticated operator record for the revision, SHA-256 of `outside/T11/policy.tar.zst` and SHA-256 of `outside/T12/workflows.tar.zst.files.json`. Keep `policy.tar.zst` and the following small files outside git. In a separate records directory, place the T12 index at its root and retain these exact paths from the matching `workflows.tar.zst` archive. Each selected member is verified against the pinned index.

- `workflows.tar.zst.files.json` (the index beside the archive)
- `pilots/json/final/bundle/reviews/inventory-ci.json`
- `frozen/conflict-report.tar.zst.files.json` and `frozen/conflict-test.tar.zst.files.json`
- `frozen/json-open.tar.zst.files.json`, `frozen/json-survived.tar.zst.files.json` and `frozen/json-timeout.tar.zst.files.json`

Use direct paths without symlinks. Set the shell variables from independently reviewed custody records. For a new capture, keep the same case population and use its own revision and pins.

```sh
python3 -IBS tests/refusal_audit/test_offline.py
python3 -IBS tests/refusal_audit/check.py "$POLICY" "$RECORDS" \
  --revision "$REVISION" --policy-sha256 "$POLICY_SHA256" --index-sha256 "$INDEX_SHA256"
```

Exit 0 requires all 51 refusals and all four in-run failures. Exit 1 lists disagreements by case. Exit 2 indicates invalid or incomplete inputs. Keep the output with the operator review.

## Evidence and limits

The T12 pilot indexes independently bind the source tree, protected inputs, generated outputs and operator record. The audit reconstructs the ordered record digest, settings, active grant, source identity and requested file inventory. It hashes the entire T11 replay and applies the raw case edits to predict both maps. The swapped ELF must match the preserved counts test executable. A removed module retains only its expected hash. Symlinks suppress the direct inventory. Unknown runs and changed operator scopes suppress the anchor too. These incomplete observations require explicit limitations.

Each refusal must show the mapped changes without credit for previous actions, checks, receipts or executable identity. The separate in-run cases `conflict-test`, `open`, `survived` and `timeout` retain their own pilot records, maps and logs. A real failure can include executed actions.

T11 fixtures are stable across each report command. The synthetic drift control changes raw source bytes between observations and detects stale source IDs, copied maps and missing limitations. It cannot establish that the host independently sampled twice. A runtime drift claim requires a separate measured execution with externally observed snapshots. This check assumes authentic operator archives and the existing T11 command and process review. Its result covers N05 evidence only.

## Historical negative control

Qualification **50646508453** at `7401ad6ebaa7fc51324fbec66a004ba59309ebcb` must exit 1. Its T11 policy and T12 index yield 51 empty-map mismatches and four matching in-run cases. The qualification checksum manifest gives these SHA-256 pins.

```text
ba5b910ca81e961aabd551aec5c3a02fb04511bc2a6a47ab0f47f26258b05d09  outside/T11/policy.tar.zst
beb7644ccd13096e9d6a2c313a84c6df2712bc8e7f5f99a52e3fbe2236c07eb7  outside/T12/workflows.tar.zst.files.json
```
