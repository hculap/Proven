# Independent technical review of the wire expectations

**Disposition — retain the single-fault cases. Resolve the conflicts below before freezing the baseline.** This is an engineering recommendation. Owner approval, product verification and release acceptance remain open.

## Scope and reproducibility

Reviewed [PRD v1.0](../../Proven-PRD.md) §§05–09, 11.1, 15, A and C.1, [prior findings](../PRD-REVIEW.md#medium-findings-and-proposed-clarifications) lines 80–112, [all wire sources and README](../../tests/wire/) and [both reference documents](../../tests/contract/reference/). The expectations import no product or generator logic. The test files were untracked at HEAD `b4a4b281801b2413300db6a85f25b28dcbc9bf2e`. Reproduce the snapshot digest and selected offline checks from the repository root.

```sh
LC_ALL=C bash -c 'sha256sum tests/wire/README.md tests/wire/*.py tests/contract/reference/*.json | sha256sum'
# 388db17f43c03775f272afa7cf4a47f0f4baf89747d7a398d4ee7f75c40a2113
python3 -I -B tests/wire/test_offline.py OracleTests Vectors \
  ResponseTests.test_closed_schema_and_framing ResponseTests.test_head_and_openapi
# 10 tests passed
```

Independent in-memory checks confirmed canonical JSON, limits, operation/status sets, parameter bounds, required and closed objects, POST 400 alternatives and contract IDs. The extension adds `can_reserve` with V08/V10/V11 and preserves the three base operations. T06 still needs the pinned validator, generated examples and schema comparison, edit rejection and live byte comparison (§15). This review ran no server, verifier, network or CI job.

## Recommended interpretation for the owner

| Conflict | Recommendation and basis |
|---|---|
| §A.1 line 805 versus §§05.2–05.3 lines 236–259 and §08 line 399 | Apply unchanged state to incomplete reception, including receive expiry. POST (1,3) from (10,4) then leaves (10,4). Once committed, send expiry leaves (7,4). An explicit repeat leaves (4,4). Rollback after send failure would contradict the single commit point. Keep both tests. |
| Multiple framing errors (§05.2) | Prefer oversized header 431, malformed framing 400, nonempty GET 400 even at 1025 B, missing POST length 411, then other oversized payload 413. Treat duplicate Content-Type as ambiguous framing 400. Choose path, method with Allow, then media. A single unsupported media type gives 415. Clarify token casing and quoted UTF-8 before adding fixtures. |
| Escaped literal (§§05.2–05.3) | `/%68ealth` could produce 404 by literal lookup or 422 by the percent rule. Recommend 422 for percent escapes in the path after framing, without decoding, as an explicit exception. Plain missing paths remain 404. The corpus already covers `/inventory/%31`. |
| Lexical precedence (§05.3, §11.1) | After media selection, scan the complete POST lexical profile before field and range checks. Duplicate unknown keys and junk after overflow give 400. A legal long integer or `-0` gives 422. Recommend 400 for malformed JSON plus an unknown query field. An empty query supplies zero fields. Missing required quantity and ID 3 with quantity 0 give 422 before lookup. |

The multi-fault and escaped-literal choices above lack dedicated vectors in [corpus.py](../../tests/wire/corpus.py#L222). Record the ruling and add those cases. Also exercise simultaneous legal maxima of 8192 B headers and 1024 B body (§A.1).

## Gaps and sensitivity

* **T07/N03.** [The trickle](../../tests/wire/suites.py#L210) starts with complete headers. A server restarting its clock on the first body byte could pass. Delay header completion, then stall the body. Also finish a separate valid request just before expiry. The 4.8–5.6 s window can accept early expiry. Inspect remaining time before each read/write against separate absolute 5 s budgets. Retain the 2 s recovery check (§06).
* **T07/F06.** [The pressure client](../../tests/wire/suites.py#L146) closes after a diagnostic and one byte. A sender waiting for peer closure could pass. Observe server release of the accepted socket while the peer remains open. Verify the fixture uses production's bounded send path. A production disconnect alone cannot establish failed writes. Keep independent writes isolated at initial stock and mark repeats as intentional state histories.
* **T04–T06.** [The journey](../../tests/wire/suites.py#L24) restarts immediately after OpenAPI retrieval. A reset on successful retrieval would pass. Read both products before restart and add malformed input after a debit. [Response comparison](../../tests/wire/response.py#L74) rejected a well-framed `{"id":1.0,"available":10}` for GET 1 in an offline probe. Record integer token spelling as a stricter serialization check. §07.2 permits integral values in schema validation and §05.3 restricts POST input.
* **T08.** [Trace expectations](../../tests/wire/corpus.py#L62) correctly count one reservation entry for domain 404/409 and zero for pre-domain errors. Require checked handler-local counters, independently checked symbol and validator substitutions, and both ELF identities (§§09.2, 15.1). Status-derived counters could mimic these traces. Add a pipelined trace requiring exactly one entry.
* **T09/N04.** [The oracle](../../tests/wire/oracle.py#L69) and [runner](../../tests/wire/suites.py#L253) match §A.1. Offline enumeration yielded 600 reads and 14/186/100/100 POST results for 200/409/404/422, ending at (0,0). The barrier allows either winner. Settled socket counts measure process-owned socket inodes. Neither the race nor the counts establish general concurrency or memory safety.
* **Acceptance controller.** [run.py](../../tests/wire/run.py#L89) permits scoped PASS with pressure absent or T08 omitted. Require `completeWireCoverage`, exact suite membership and provenance for each build alongside separate T06 and mutation results (§C).
