# R9 prepared checker controls, independent readback

**The original matrix remains REJECTED. The separate twelve-group selection reproduces MATCH for PREPARED_CONSUMERS_ONLY.** I reviewed this as `codex-review-exports` under the AG05 integration requirement in `docs/POC-AGENT-SCOPE.md` and the schedule and trust boundaries in `tests/decision/audit.md`. The [machine-readable review](prepared-review.json) records the source, artifact and audit hashes, worker identities, group counts and exclusions.

## Failed group and replacement

In run `50800249825`, job `156772335268` failed on `006-modern-test-prove-2`. I reproduced [the original rejection](incident/first-result.json) and [incident reconstruction](incident/result.json) from the retained ZIP, inner archive, job log and call copies. The target consumed all four checker decisions, including the second proof for unit observations. The client returned `TESTED` with exit 0. No result was removed at that point. The earlier authorization loss concerned a different request. The watcher left no diagnosis of why it missed the intervention. The original test subject has five complete call records and one interrupted observation. Its one earlier loss and the six recorded mutation losses contribute **zero** to the selection.

The [replacement schedule](incident/README.md) selected only `modern-late` in a separate first-attempt run `50815967676`, job `156825988629`. Its worker began at 13:55:04 UTC on 21 December 2026 after the failed worker ended at 13:29:54. The original `legacy-late` worker was still running. Its terminal observation confirms the aggregate failure and all original job and artifact identities. The replacement measured both subjects anew. It retained 20 prerequisite calls, four opening or restored positives, and eight storage refusals on genuine affirmative outputs. The test lost authorization 2 and proof 2. Mutation lost authorizations 2 through 6 and proof 2. Among its 132 requests the checker recorded 124 consumptions and eight refusals. The other eleven groups match the first matrix byte for byte.

## Binding and counts

The [signed SDK descriptor](../sdk-r9/descriptor.json) identifies source `eb28db19e760a4a5729c2cd87b154959b521aa1c`. The worker revision `23b8982c5bd066aec6ce44019e2a988bd6d8b13e` is a descendant. Their full inventories differ at 79 paths. I compared all 274 covered file modes and contents, the workflow, observer and reader. Only `groups.json` changed under the decision controller. The scheduling commit itself changed only this roster. Both full source manifests match their own Git revisions. The prepared CLI, checked program, replacement program and tracing executable each have one digest across the selection. The prepared CLI differs from the signed SDK executable. The JSON identifies both separately.

The selected archives contain 36,608 files including checksum lists. I independently streamed the selected and excluded archives as data, verified their file digests, and joined the checker sessions, reserved request and nonce values, process results, frame headers, affirmative replies, final records, fault receipts and call records. All 2,190 challenge values across the thirteen archives were distinct. The selected totals below come from the raw records reconciled to both matrix audits and [the compact selection](prepared.json).

| Selected observations | Count |
| --- | ---: |
| Subjects including three isolated cold starts | 40 |
| Calls including prerequisites | 368 |
| CLI prerequisites, including six expected exit 4 open goals for explain | 150 |
| Direct CLI / legacy stdio / modern stdio | 94 / 62 / 62 |
| Direct positives including restorations | 77 |
| Missing / substituted executable, exit 3 before checker use | 31 / 31 |
| Genuine lost results, exit 6 | 79 |
| Losses at authorize / display / prove / strict | 47 / 11 / 20 / 1 |
| Checker requests / consumed / refused | 970 / 891 / 79 |

The 891 consumed requests include 528 prerequisite gates, 237 on successful direct calls and 126 legitimate earlier gates on later refusals. Each lost request was the last at its intended ordinal. No subsequent grant or prohibited completed effect appeared in that call. The replay checked stored receipts, response identity, verdict and publication evidence, report state and restored positives. The six open goals are diagnostic inputs with no proof credit.

## Replay and controls

I used network-isolated Bubblewrap with read-only evidence and inspected offline readers. No archived file ran. For each of the original, selected and coordinator-reacquired indexes I ran the first command below with its own path and SHA-256 from the JSON. The incident command uses the retained layout in [the incident instructions](incident/README.md). The last command uses the selection reader from `6623c8052fdf0f1a947bcb252dc5a8f9b33cbefb` with the selected index mounted as `index.json` beside its captures.

```sh
python3 -IBS tests/decision/audit.py --index "$INDEX" --index-sha256 "$INDEX_SHA256"
python3 -IBS "$INCIDENT/check.py"
python3 -IBS tests/decision/test_audit.py --calibration \
  --archive "$CAPTURES/50800249825-cli-proof/decision.tar.zst" \
  --sha256 886f4ed2613b5e215269ae63031bff1b83a7248f0cabf7d28371707a0853fe41 \
  --revision eb28db19e760a4a5729c2cd87b154959b521aa1c --run-id gh-50800249825-1
python3 -IBS tests/decision/reacquire_checks.py "$SELECTION" "$SELECTED_REPORT" --release r9 -v
```

Both original and selected reports reproduced byte for byte with exits 1 and 0 respectively. I independently rebuilt the compact selection. Its `original` field binds the successful selected index and report. The initial rejected index and report are separately pinned in this review. A second acquisition by the coordinator also replayed exactly against its own index. Compared with the selected report, only the index digest and the observation and capture digests of ten groups changed as the first run finished. All archive, job and decision identities stayed fixed.

The incident reader refused five altered cases. The CLI proof calibration rejected eleven in-memory changes and reproduced the positive before and after. The selection suite matched twelve captures, rejected 308 field changes or group omissions, and refused three other release selections and one invalid selector. For each group `requestJoinSha256` commits to the audit call order using an array of `[recordSha256, [[request, nonce, finalSha256], ...]]` with decimal strings and compact UTF-8 JSON followed by one newline.

## Disclosure and limits

The recorded Ubuntu label covers two guest inventories. For the two `modern-late` workers, 58 paths occur only on the first guest, 41 only on the second, and the sole changed shared entry is `/etc/ld.so.cache`. The respective inventories contain 24,901 and 24,884 entries. The matrix requires identical covered product and CLI plus per-worker evidence. No identical-host or timing inference follows.

I previously contributed to export review and MCP evidence tooling and reviewed prior controls and R9 evidence on this project. I did not run these hosted workers or acquire their network records. This read relies on acquisition by the coordinator, Git objects, recorded metadata, hashes and truthful isolated observations. The public summary omits transcripts, challenge values and private paths. The two stdio revisions used one observer. Cold `dev` loss controls are separate from missing and substituted checker controls with a prior deployment. Installed consumers, additional developer paths, independent clients, protected CI, formal proofs and participant trials require their own evidence. This review carries no approval or release decision.
