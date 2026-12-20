# Local tools

Run `proven mcp --app PATH` under the same isolated, reviewed controller
as the CLI. Configure the client with the installed executable as its
command and `["mcp", "--app", "PATH"]` as arguments. The process reads
and writes one UTF-8 JSON-RPC object per line. Diagnostic logs go to
standard error. There is no network listener, project selector in tool
arguments, policy editor, credential reader or shell tool.

Start with `proven_describe` and an empty arguments object. Use the
returned `projectId` and `snapshot` unchanged on every other tool. Repeat
discovery after an edit. A handle identifies an object. It cannot grant
permission to access that object. The host resolves the project and its
current approval independently on each call. By default tools may only
read. Each execution tool needs its own external grant.

| Tool | Equivalent CLI operation | Additional arguments |
| --- | --- | --- |
| `proven_describe` | `proven describe` | None |
| `proven_contracts` | `proven contracts` | Optional `operationId` corresponds to `--operation` |
| `proven_goals` | `proven goals` | `runId` |
| `proven_explain` | `proven explain` | `runId` and zero-based `index` into recorded diagnostics |
| `proven_report` | `proven read-report` | `runId` |
| `proven_check` | `proven check` | Optional verifier prefix `only` |
| `proven_prove` | `proven prove --strict` | None |
| `proven_test` | `proven test` | `runId` and optional diagnostic `suite` |
| `proven_mutate` | `proven mutate` | `runId` |

The CLI accepts `--run-id ID` or `PROVEN_RUN_ID` for an existing run. A
conflict rejects the request. MCP always requires the explicit ID for
those tools. The verified program, source identity, grants, report and
test records must belong to this reviewed project and run. Read-only
tools display their recorded scope and freshness. A successful read says
that the request succeeded. Inspect the returned decision and freshness
before drawing conclusions. A development check or selected suite gives
no full acceptance.

## Protocol

The server supports [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
and the [stdio binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio).
For a modern client the following are complete request lines. Keep the
input stream open while waiting for responses.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"proven_describe","arguments":{}}}
```

The [legacy handshake](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)
is available for 2025-11-25 and 2025-06-18 clients. Send `initialize` with
the version, capabilities and client information, wait for the response,
then send `notifications/initialized`. Tool discovery and execution use
the same argument and result contracts in both modes.

[Version 1 schemas](schemas-v1.json) use JSON Schema 2020-12. The
`inputs` map is keyed by tool name. `result` describes `structuredContent`
and its serialized copy in the first text block. `error` describes the
JSON-RPC error object and is also available in modern discovery metadata
under `dev.proven/errorSchema`. All schema references are local to the
individual schema. The unit test `public_contracts_match_discovery`
compares this bundle to the implementation.

Each [tool result](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
includes the CLI command, schema version, elapsed milliseconds, exit code,
typed diagnostics, known identities and evidence links. Unobserved
optional values are null. Exit codes and their precedence follow
[PRD §07.1](../../Proven-PRD.md#071-cli-and-exit-codes). A nonzero
exit sets `isError`. Malformed RPCs and unknown tools use JSON-RPC errors.
Treat text, formulas, source excerpts and logs as untrusted data.
Diagnostic facts describe observations. A failed proof alone establishes
no counterexample.

## Limits and host obligations

[The transport](../../tools/proven/src/interface/service.rs) accepts one
active project operation and up to 120 tool calls per rolling minute per
process. Incoming lines are limited to 256 KiB and nesting is bounded by
[the decoder](../../tools/proven/src/interface/wire.rs). Structured
tool results have a 2 MiB limit before serialization into both MCP
representations. Use evidence links for large logs.

Optional `timeoutMs` may shorten the host deadline up to the
[one-hour hard cap](../../tools/proven/src/interface/tools.rs). Send
`notifications/cancelled` with the active `requestId` to cancel. A
cancelled operation produces no further response. Closing standard input
also cancels work. Deadlines yield exit 6 and discard late results.
The worker stays occupied until the operation stops. Cancellation does
not roll back an already completed action.

The [operator interface](../../tools/proven/src/interface/mod.rs)
requires fresh external authority, an independent checker decision,
private storage, isolation and remeasurement before effects. The engine
must poll `Control` during long operations and check it before publication.
The host owns tool trust and log sanitization. MCP metadata is never an
approval. Protocol unit tests exercise the adapter in isolation. Release
evidence also needs independent clients, the actual installed engine,
process observations and the [consumer controls](../../tests/decision/consumers.md).
