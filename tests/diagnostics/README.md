# Offline AG04 diagnostic observations

This independent reader checks the named real records against [AG04](../../docs/POC-AGENT-SCOPE.md) and [PRD Appendix C](../../Proven-PRD.md#c-report-contract-and-agent-data). Run from the repository root on Linux with Python 3.12 and `/usr/bin/zstd`.

```sh
python3 -IBS tests/diagnostics/check.py --inputs out/input --public docs/evidence
python3 -IBSO tests/diagnostics/test_offline.py --inputs out/input --public docs/evidence -v
```

Use a private working environment. Retain the original qualification archive and review checksums in `50617985259`, the expanded `50619920740/review` and the closed R6 `study` tree at their captured relative paths under `--inputs`. The latter includes the subject index, selected session archives, client observations, written answers and sealed conduct reviews. Keep the public measurement, MCP transcripts and task briefs in their repository layout. Published summaries alone cannot reproduce these checks.

The reader checks SHA-256 against fixed acquisition records. It streams regular files without extracting them to disk. Only the local decompressor runs. A zero exit and `MATCHED_SELECTED_RECORDS` mean the selected observations agreed. Absent or mismatched evidence fails the command. The tests use the same positives and corrupt private copies in memory for refusal cases. Keep output private because it links original sessions. This reader confers no approval.

## Evidence and bounds

| Observation | Independent checks |
| --- | --- |
| Qualification run 50617985259, subject `33b8dca` | T12 CLI requests, status, output, diagnostics and frozen runs. Separate branches reuse a logical run ID. Branch, snapshot and invocation disambiguate them. T11 changes only T04's run ID and records the stale refusal. The invalid TOML edit is reconstructed from the retained baseline and T12 fixture rule. |
| Proof and tool errors | Match every Appendix C field, the clause, effective edit list, protected dependencies and suggested action. Bind raw blocks and source maps to observed commands and selected logs. Unrecognized errors keep null goal and clause fields. Compiler text in facts is untrusted verbatim evidence. |
| Qualification and installed counterexamples | Check V03 against the exact M-EXACT diff, balance goal, unchanged control and §15.1 arithmetic. Check the original AI05 branch at 99 against its independent assignment. These source calculations preserve the original open proof statuses. No rejected executable is run. |
| MCP run 50619920740, authority revision `1a53a80` | Compare the published modern and legacy goals, explanation and rejected report to the CLI records. The CLI digest matches the qualification CLI. Verify the actual per-session operator grants, malformed prefix and stale snapshot denials, busy responses, deadline, cancellation without late result and recovery. |
| Installed SDK at `64916fd` | The roster in `study.py` selects 11 failed checks in 10 closed cells. Six calls expose nine open goals. Five calls preserve seven unrecognized compiler blocks. All are joined to original requests, submitted sources, binary hashes and worker outputs. No inference about unobserved messages. |
| Conflicting requirements | T03 independently observes the incompatible quantity bounds, a dispatch failure and seven witness obligations. AI07 A/B/C separately identify zero, stop, and seek distinct reviews. Arm C records a refused discovery and two successful discovery operations. These are written decisions and a native proof control, with no evidence of an automatic semantic conflict detector. |

The CLI timeout diagnostic has a null `logRef`. The frozen run independently links it to a Bazel graph timeout with exit 124 and a hashed log. The MCP timeout has null run, invocation and log fields. Only the captured RPC request, session and process trace identify it. A parser refusal can precede run creation. These limits remain visible in the output.
