# Independent stdio clients

[AG01–AG02](../../docs/POC-AGENT-SCOPE.md) need live sessions on the
verified SDK. [modern.py](modern.py) implements per-request MCP in Python
and invokes the CLI separately. [legacy.mjs](legacy.mjs) implements the
older initialization handshake in Node.js. They share no protocol code,
SDK imports, generated clients or application logic. The Python client
uses the pinned [validator environment](../../toolchain/validator.sh).
The Node client uses only built-in modules.

## Independent preparation

Freeze and authenticate the installed SDK, external trust bundle, reviewed
fixtures and expected outcomes **before** capture. Use isolated Linux
guests with only loopback, disposable HOME, no credentials and trusted
read-only operator files outside the app. A reviewer supplies each plan
and its SHA-256 independently of the run under test. Use absolute, direct
paths. Only the operator sets `PROVEN_AUTHORITY` and
`PROVEN_AUTHORITY_SHA256`. The clients check the grant file against that
digest and pass the two variables through a restricted environment.
The request has no grant parameter.

Prepare one JSON object per mode. Each requires `schemaVersion` equal
to 1, an independent `session` label, `mode`, `cliSha256`, `projectId`,
the approved `snapshot` digest and exact arrays `operations` and `writable`.
The remaining fields follow [the plan contract](modern.py).

| Mode | Additional required fields | Subject |
| --- | --- | --- |
| `read` | `runId`, `operationId`, `propertyId`, `contractSha256`, `goal`, `diagnosticCode`, `index`, `decision`, `reportSha256` | Reviewed open proof with its actual rejected report. Use the zero-based diagnostic index and exact verifier identifier. Run both clients. |
| `execute` | `only`, `suite`, `proof` | Reviewed passing control with all execution grants. Expect the named proof decision. Run development, a filtered check in both interfaces, strict prove, subset and full tests and isolated mutation. |
| `deny` | `runId`, `foreignRunId` | Read-only authority with an existing run. Use a valid run ID belonging to a different project for the foreign record. Includes malformed frames, invalid arguments, denied grants, stale handles, rate limiting and recovery. |
| `interrupt` | None | Reviewed project with permission to run development checks. Check deadline, cancellation during a live call, suppression of late results and recovery. |

Use the same reviewed subject and evidence for the two `read` sessions.
Identify captures separately by client and transcript digests. The
operator must also observe launches and effects independently. Keep the
[process observations](../sdk/observer/README.md), checker receipts and
[consumer controls](../decision/consumers.md). A refusal transcript alone
cannot show that no candidate process started.

## Commands in the prepared guest

Run the first command for every mode with separate plan and output
locations. Run the second with the read plan.

```bash
"$VALIDATOR/bin/python" -IB tests/mcp/modern.py \
  --cli "$CLI" --app "$APP" --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --out "$MODERN"
node tests/mcp/legacy.mjs \
  --cli "$CLI" --app "$APP" --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --out "$LEGACY"
```

Archive `session.json`, `discovery.json`, `messages.jsonl`, the controller
and plan revisions, and the original source and executable observations.
The clients preserve the structured wire messages and hashes. Deliberately
malformed inputs and stderr retain counts and digests only. Keep the raw
operator logs separately. The public transcript assumes vetted public
fixtures. The built-in credential filters are a backstop. Review for
sensitive material before publication.

The modern client compares command results, goals, diagnostics, evidence
paths and digests. Invocation IDs must differ. Elapsed times are
observations. Only the newly issued run directory component of an
explicit file field may vary for a fresh filtered check.

The following local client checks need no product execution and cannot
serve as acceptance evidence.

```bash
"$VALIDATOR/bin/python" -IB tests/mcp/test_offline.py -v
node --check tests/mcp/legacy.mjs
```
