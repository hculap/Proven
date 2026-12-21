# R9 MCP observations

[Hosted run 50800249702](https://github.com/hculap/Proven/actions/runs/50800249702/job/156772253011) at `eb28db19e760a4a5729c2cd87b154959b521aa1c` exercised five local stdio sessions. All used the source-built Rust host `625d1bd22b44ea894ee4ce29bcd6106353a355be8c94d2f0888532ad86775843`. The [Python client](../../../tests/mcp/modern.py) negotiated 2026-07-28. The [Node client](../../../tests/mcp/legacy.mjs) used 2025-11-25. Installed SDK tests use a separate executable and receipt.

| Recorded session | Checked behavior |
|---|---|
| [Modern](read/modern/messages.jsonl) and [legacy](read/legacy/messages.jsonl) reads | Both agree with the CLI on description, contracts, goals, explanation and report. The rejected report hashes to `dcdbe948a9b873bfb397bf192213d27b51772cf13ef2d69a3f1213d32cc08deb`. |
| [Granted operations](execute/modern/messages.jsonl) | Filtered check, full check, proof, test and mutations. Run `p-8942ce4f10283c95916730a7f5452eba`. The original executable, published product and verdict payload all hash to `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. |
| [Denials](deny/modern/messages.jsonl) | Invalid requests, refused capabilities and protocol errors. The full archive includes the [process observation](../../../toolchain/mcp/probe.py) of the client, server and two descriptor-based checker launches. File `deny/modern.exec.log` hashes to `adb5717fc9cc223628806a83f2fae2f7cc8c13b5877bf880f1f1bb9337946257`. |
| [Interruptions](interrupt/modern/messages.jsonl) | Cancellation and recovery with a subsequent request. |

## Offline replay

```sh
(cd docs/evidence/mcp-r9 && sha256sum --strict -c SHA256SUMS)
python3 -IBS tests/mcp/public_read.py --release r9 docs/evidence/mcp-r9
python3 -IBS tests/mcp/test_public_read.py --release r9 --root docs/evidence/mcp-r9 -v
```

The [screened ten files](SHA256SUMS) retain synthetic hosted paths and opaque IDs. The checksum list hashes to `a9fb6f72d7920392bb28bf6caf6fccf425495a33da999688216dee715b69d238`. The reader counted 357 events, nine tools and 154 typed replies. Its JSON including the newline hashes to `4b12cb62bb1ca11a3f976684cab128587352752169f74336dc9dde571df7a6fe`. All ten tests passed for each of R6, R7, R8 and R9 including substitution controls. R7, R8 and R9 share the Inventory ELF hash but have distinct transcript and report pins.

Reacquire the full run from the exact source revision for process, state, binary and side-effect checks. From a clean checkout at the above source run the following with GitHub artifact read access.

```sh
set -eu
d=$(mktemp -d)
python3 -IB toolchain/cycle/measurement.py mcp 50800249702 eb28db19e760a4a5729c2cd87b154959b521aa1c "$d/input" >"$d/mcp.json"
echo "3d5f3647742c4393ade04b5728e5003bb143606c66852a6af7a8d09806059ba9  $d/mcp.json" | sha256sum --strict -c -
```

The measurement binds artifact 17440081998 and its nested archive `c3257e4669e6f896705b2a3b6bbf7c0b41224ff5a75a38fde31db721c148546c`. All 3,021 ledger entries matched on acquisition. Benchmark decisions and release authority require separate evidence.
