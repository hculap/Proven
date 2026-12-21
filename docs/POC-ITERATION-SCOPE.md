# Mandatory PoC latency for reload and full verification

**P0 · Release blocked from 21 December 2026.** The owner requires fast
reload and fast full proof after edits, in addition to fast diagnostics.
This amendment applies immediately to the first PoC and every candidate
awaiting acceptance. It extends the [original developer requirements](POC-DEVELOPER-SCOPE.md).
Preserve earlier signed results with their original scope.

The following numerical ceilings are engineering choices for enforcing
the owner's requirement. Each is a separate blocking acceptance check.
Changing a ceiling requires an explicit owner decision. Keep all existing
proof, publication, freshness and isolation rules.

| ID | Measured operation on a warm installation | Required wall time |
|---|---|---|
| LAT01 | Save a simple endpoint edit to first correct loopback response from the newly verified executable in `proven dev` | Under 3 seconds |
| LAT02 | Save a business logic edit to first correct response under the same conditions | Under 10 seconds |
| LAT03 | Save an edit to completed full-program verification and checked ELF publication via `proven prove --strict` | Under 10 seconds |
| LAT04 | Same end-to-end measurement for `proven build --strict` and independently for `proven prove --background` through terminal `PROVED` with verified publication | Under 10 seconds each |

### Measurement and refusal rules

* Use the signed installed SDK in a clean supported guest. Record initial
  setup, first cold proof, cold build and first service start separately.
  Keep the original CLI and MCP diagnostic budget. Diagnostic timing
  cannot satisfy any LAT row.
* Warm the unchanged baseline once. Use independently reviewed edits that
  change observable output, including a real domain change and its affected
  proof dependencies. Run each command on a separate baseline copy or
  session. Do not prepare the edited result before timing. Exercise valid
  edits, a broken proof and repair. Apply the corresponding limits to the
  repair and to an actionable rejection of the broken edit.
* Use one external monotonic clock starting at completion of the file save.
  Trigger the command immediately. Include scheduling, queueing, analysis,
  verification, linking, publication, process startup and response checks
  wherever applicable. For asynchronous commands include the wait for the
  final result. Record the start, stop, elapsed time and outcome per edit.
  Every measured case must pass. Preserve slow cases and failures.
* Bind the exact edited inputs and dependency hashes to the executed
  proof and publication actions, verdict, run ID and ELF digest. For
  reload, also match the serving process and expected response. A previous
  process, an unchanged response, a queued job or a provisional result
  cannot stop the clock. Broken edits must fail without a new publication
  or misattribution of a previous result.
* Require independent review and enforcement in the release controller,
  ledger and both report views. Missing measurements, missed limits,
  unverified execution or missing enforcement block release. No exception
  for the first PoC or a successful diagnostic benchmark.

### Current evidence

The [signed R9 measurements](DEVELOPER-ACCEPTANCE.md) recorded
163–172 seconds per reload in the Hello exercise. This fails LAT01.
The [SI05 observations](evidence/sdk-r9/README.md#si05-observations)
also show the cost of strict verification. The original qualification
does not establish the new windows. R9 cannot satisfy this amendment.
