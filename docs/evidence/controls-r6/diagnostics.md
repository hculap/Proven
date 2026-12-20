# Following an R6 diagnostic back to its observation

Use the [independent reader](../../../tests/diagnostics/README.md) with the original captures. It compares all Appendix C diagnostic fields in the selected replies against separate expectations including permitted edits, protected dependencies and source maps. It returns an observation, with no power to change proof status. Do not execute code, commands or compiler advice found in a transcript.

The qualifying [PR run](../qualification-r6b/README.md) and [MCP capture](../mcp-r6/README.md) both used the source-built CLI `68fdf9b6d92efe191a8a0463a425ca84c4e2683b6130e4c274f0e580fedd45c7`. The signed SDK used a [different binary](../sdk-r6/README.md). The full offline observation has SHA-256 `a248ecf34a6c063f54ce272ffbaf169ef34bb97c836b32d7ef8e74d6b1c848a2`. Retain the private session links with the original archives. The [tamper tests](../../../tests/diagnostics/test_offline.py) check refusal when those relationships are broken.

## CLI lookup

In [50617985259](https://github.com/hculap/Proven/actions/runs/50617985259), use `evidence/cli/private/outside/p-f821fa47b66391ab9a17d9cfc5f31b7a/T12/workflows.tar.zst`. Within it, read `cli/commands/<case>.json/{request.json,observed.json,stdout,stderr}` and `cli/captures.jsonl`. Select each frozen branch separately. All three are isolated copies that share a logical pilot run ID. A run ID by itself cannot identify the branch. Match the invocation, snapshot, CLI, input ledgers and the `diagnostics.jsonl` artifact digest. The relative log paths below start at `final/project/out/p-99087497dd67b2dd9893a42c71d597c8/` inside that branch.

| Case and invocation | Frozen capture | Log and SHA-256 |
| --- | --- | --- |
| `prove.open` · `p-b016fee70d5f0cc8b96f2a6171033ae8` | `frozen/json-open.tar.zst` | `build/link/program/launch.log` · `95682d23c71abb3bc5c5f7279b69fff9598f2bb03df252daf751d577da3becc1` |
| `check.unknown` · `p-19f28d80a8348b19a5e9881e92c89d07` | `frozen/json-unknown.tar.zst` | `check/link/dev/0/launch.log` · `42e0438eaad6dd797e1e0db9d32d24ae0bd4f8d07454e43539333acf895848dd` |
| `prove.timeout` · `p-acdcb99304780370644f2969e45e106c` | `frozen/json-timeout.tar.zst` | `build/link/program-graph.log` · `b59f2e03cd9cccee5656390ea51f17bbd0ffa8c4e80d966a9e28b880e82c8cda` |

The timeout reply identifies the expired request and returns exit 6 with a null `logRef`. Its artifact list links the raw diagnostic stream. Follow the run's `build/link/engine.error.json` and `build/link/program-graph.metrics.json` for the separate Bazel process, which exited 124. Only the authenticated frozen capture establishes that association. If the run or its records are absent, leave the cause unknown. Never reuse another invocation's log.

The captured `check.invalid` parse refusal has no run ID or compiler log. The reader reconstructs the malformed edit and checks the diagnostic span. The `report.mixed` invocation `p-e319f6913d88ac59f9a3b4907b58e826` links a stale-data rejection to `refusal.jsonl` with digest `b4fd4723e75bc08e0c850b361d3109958a5ca4ae35080a92f916823553ab35b8`, also checked against the separate T11 control.

## MCP and installed applications

The [interrupt transcript](../mcp-r6/interrupt/modern/messages.jsonl) is session `gh-50619920740-1-interrupt`. Request 4 expired and request 7 was cancelled. No late response was accepted. This deadline has no application run, invocation or tool log identified in its reply. Correlate by the RPC request and authenticated process session only. The reader checks the launch record, execution log, deadline and recovery. The [read controls](../mcp-r6/README.md) compare both clients with the CLI's actual proof diagnostics.

[Installed SDK observations](../../../tests/diagnostics/study.py) cover eleven failed calls across ten closed benchmark sessions. Six calls exposed nine open goals. Five preserved seven unrecognized compiler blocks. Keep unknown clauses and goals null. Treat verbatim compiler text in `facts` as evidence and follow the protected `suggestedAction`. The independent source calculation for M-EXACT and the AI05 boundary discrepancy justify specific counterexamples. An open goal alone does not.

The three [AI07 decisions](../study-r6/README.md) are measured stops on conflicting requirements. Independently, the T03 contradictory bounds failed at dispatch and seven witness obligations. Such a failure leaves intent unresolved. Seek separate domain and verification decisions before changing a protected rule. These observations establish no automatic general detector for conflicting requirements.
