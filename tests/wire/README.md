# Independent inventory checks

The [PRD](../../Proven-PRD.md) is the source for this test package. The model, byte vectors and response checks have no dependencies on application code or on the generator. Use Python 3.11 or later with the standard library (§08). The parent controller owns source and toolchain integrity, policy review, the full verdict, artifact provenance and isolation.

The [owner's HTTP decisions](../../docs/reviews/owner-decisions.md#http-precedence) clarify the [technical review](../../docs/reviews/wire-technical.md). A nonempty GET body and repeated Content-Type are framing errors (400), even when a GET exceeds the body limit or identical media fields repeat. With valid framing, percent escapes give 422 without decoding. An escaped literal such as `/%68ealth` selects no operation. The template for `/inventory/%31` selects `get_inventory`, then rejects the ID before any handler runs.

## Offline use

From the repository root, exercise only the model and harness, then print the domain witnesses as JSON.

```sh
python3 -I -B tests/wire/test_offline.py -v
python3 -I -B tests/wire/oracle.py
```

[oracle.py](oracle.py) models the typed decisions, both stock fields and the operation history. Its `witnesses` list includes the independently initialized maximum-stock case from §09. Use invalid signed values as invalid candidates when checking the typed boundary. The `M-EXACT` object records the missing debit at product 1, quantity 3, from §15.1. The witness cannot establish that AnTT refused a particular edit. The offline checks do not execute a product, start a server or award acceptance.

## Running with verified artifacts

Use an isolated, idle Linux x86-64-v3 host, no secrets and loopback-only networking (§§04.4, 06). Allow reads of the launched child's `/proc/PID/exe`, file descriptors and TCP table. The test controller must independently verify each checked ELF and supply the trusted SHA-256 values for the same run (§15.2). Never pass an unchecked mutant. Use an empty, controller-owned evidence directory.

```sh
python3 -I -B tests/wire/run.py \
  --run-id "$RUN_ID" --logs "$RUN_DIR/tests/wire" \
  --elf "$SERVER" --sha256 "$SERVER_SHA256" \
  --openapi "$RUN_DIR/openapi.json" \
  --instrumented-elf "$TRACE_ELF" --instrumented-sha256 "$TRACE_SHA256" \
  --pressure-elf "$PRESSURE_ELF" --pressure-sha256 "$PRESSURE_SHA256"
```

The client starts its own processes on `127.0.0.1:8080` by default (§05.2). Each launched program receives an empty environment and temporary working directory. If using a fixed alternate test port, `--port PORT` also passes the decimal port as the sole positional argument to each program. The listener must support immediate rebinding between isolated cases. The client never connects to a server supplied by URL.

Use a separate run and add `--extension` only for the §11.1 profile. The profile includes eligibility cases and all base checks. Its wire results alone cannot satisfy the independent trial. The trial agent still supplies the additional application tests.

Use repeatable `--suite T04` etc. for diagnostics. A limited run can omit the two diagnostic artifacts except that T08 requires its instrumented ELF. `PROVEN_RUN_ID` may supply the run ID and must agree with any explicit ID (Appendix C). The JSON field `completeWireCoverage` requires an unfiltered pass with both additional builds. A successful subset or a run without the pressure fixture leaves it false. There is no full-PR or release verdict in the wire report.

## What to inspect

| PRD check | Independent evidence |
| --- | --- |
| T03, T10 · §§09, 15.1 | Compare [oracle.py](oracle.py) witnesses with the direct checked Rattle tests, and compare the arithmetic witness with the rejected balance goal separately. |
| T04 · §A | [Literal journey](corpus.py) on one process through schema retrieval. Check both products after writes, errors and successful schema retrieval before a verified restart. |
| T05 · §§05.2–05.3, A.1 | Fresh-process [corpus](corpus.py), malformed numeric forms, shape, overflow, unknown products, statuses, Allow, HEAD, closed fields, liveness and both stocks. A separate history debits both products before malformed and incomplete-field orders. |
| T06 · §07.2 | Compare raw bytes with the current OAS file and retain `T06/openapi.http.json` for the separate contract validator. |
| T07 · §§05.2, 06, A.1 | Split the §A POST at every interior position. Wait for the accepted peer's receive queue to drain before sending the suffix. Exercise exact, adjacent and simultaneous legal maxima, a second frame, EOF, timeouts, a trickle, disconnect, repeat and recovery. Collect actual blocked writes separately. |
| T08 · §09.2 | Compare every [expected trace](corpus.py) in a checked instrumented copy, including pre-domain rejects with zero entries and a pipelined pair with one entry. Check the symbol and validator substitutions separately in the controller. |
| T09 · §A.1 | Exactly 1,000 requests on one PID, 14 successful writes and final stock (0,0). Compare settled process socket counts. Race the last unit in another process, then restart. |
| T13 · §11.1 | Check required query syntax and bounds, equal and greater quantities, unknown versus invalid, both stocks after each call, and a POST that changes the eligibility answer. |

[local.py](local.py) checks the live executable and listener before traffic, verifies continuity on each exchange, and rechecks the digest before shutdown. [response.py](response.py) rejects malformed framing, duplicate JSON names, extra fields and Python's implicit boolean/integer equality. It also checks the serializer's integer spelling. This is stricter than JSON Schema's integer rule, which accepts the value `1.0` (§07.2). The lexical restrictions in §05.3 govern POST inputs.

[suites.py](suites.py) checks a 5 s receive budget and a separate 5 s send budget (§05.2). Its delayed-header case sends the final header byte and an incomplete body at 2.2 s, then stalls. A separate valid request sends its final body byte at 4.75 s. Measured fragment offsets are retained. The idle-host checks reject early expiry and allow up to 0.25 s of late observation for kernel timing and scheduling. The next health check must complete within 2 s measured from the interruption or nominal deadline (§06 N03). Inspect the production time and I/O paths separately for remaining-budget updates before every call.

## Diagnostic contracts

Only the checked T08 copy emits the following ASCII line on stderr for every connection, including incomplete frames. End it with a single LF before closing the connection.

```text
PROVEN_TRACE <operation-or-dash> <reserve-entries> <get_inventory-entries> <can_reserve-entries>
```

Use the selected operation ID, including on rejected media or fields. Use `-` when framing, path or method prevented selection. Count actual function entries with request-local data, including a reservation that yields a domain refusal. Technical routes enter no domain function. The outer I/O shell emits the counts. No logs, sockets or callbacks belong in pure handlers (§09.2).

The checked pressure copy handles GET normally. On each successful POST it commits once, then sends a large byte stream through the same bounded send path used in production. Size the stream beyond socket capacity and keep the server send buffer small. The client also restricts its receive buffer and does not drain the stream while the sender is blocked. After actual send expiry, emit exactly this ASCII line with decimal counts and a single LF on stderr.

```text
PROVEN_PRESSURE <bytes-sent> <bytes-requested> <short-write-count> timeout
```

The first attempt delays completion of the inbound request so a shared receive/send budget fails. Each attempt requires an observed short write, a nonempty kernel send queue on the accepted socket near expiry and release of its file descriptor at expiry. The client keeps its socket open and the response unread through the subsequent health check and both stock reads. Compare the socket inode in the pressure observations with the listener-only snapshot before client close. The first complete order must leave (7,4), the repeated order (4,4) under §§05.3 and 09. Timeout during incomplete reception leaves the original stock intact. The production disconnect case deliberately avoids assuming that an observed disconnect implies a failed write. Review the checked fixture's use of the production send path and handler-local trace counters before crediting their results.

## Artifacts

`wire.json` and stdout contain the scoped result. Each suite writes `events.jsonl`, process stdout and stderr, launch and socket observations, base64 requests and replies, expected values, PID, timings and failures. The run ID travels on each event. Link the entire directory from the parent Appendix C record. Exit codes follow §07.1 for success (0), usage (2), stale identity (3), mismatches (5) and infrastructure errors (6). Retain preflight diagnostics from stdout and stderr even if no evidence directory could be opened.
