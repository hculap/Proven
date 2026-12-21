# R8 MCP observations

[Hosted run 50761926451](https://github.com/hculap/Proven/actions/runs/50761926451/job/156643182621) at `7dde37421827058d57ae24aa291c838d573a4dab` exercised five local stdio sessions. All used the source-built Rust host `768416cbae25fec86b40ac67757a7ed895bf9134eebce262c64bdb0a6691ad7a`. The [Python client](../../../tests/mcp/modern.py) negotiated 2026-07-28. The [Node client](../../../tests/mcp/legacy.mjs) used 2025-11-25. Installed SDK tests use a separate executable and receipt.

| Recorded session | Checked behavior |
|---|---|
| [Modern](read/modern/messages.jsonl) and [legacy](read/legacy/messages.jsonl) reads | Both agree with the CLI on description, contracts, goals, explanation and report. The rejected report hashes to `e1b10708380292114d95c91ce805b5bb1335eb537b2409b53f2ee534d9572878`. |
| [Granted operations](execute/modern/messages.jsonl) | Filtered check, full check, proof, test and mutations. Run `p-38b9dbcc9beae7725d2a7e2deef6b35e`. The original executable, published product and verdict payload all hash to `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. |
| [Denials](deny/modern/messages.jsonl) | Invalid requests, refused capabilities and protocol errors. The full archive includes the [process observation](../../../toolchain/mcp/probe.py) of the client, server and two descriptor-based checker launches. File `deny/modern.exec.log` hashes to `a45daf2a75a39157518d0caa90bb37ebd427d6f95024f03f5bccb6bb47d4ead0`. |
| [Interruptions](interrupt/modern/messages.jsonl) | Cancellation and recovery with a subsequent request. |

## Offline replay

```sh
(cd docs/evidence/mcp-r8 && sha256sum --strict -c SHA256SUMS)
python3 -IBS tests/mcp/public_read.py --release r8 docs/evidence/mcp-r8
python3 -IBS tests/mcp/test_public_read.py --release r8 --root docs/evidence/mcp-r8 -v
```

The [screened ten files](SHA256SUMS) retain synthetic hosted paths and opaque IDs. The checksum list hashes to `0a43d385c603a1e9c0628975b3f0666cc34e3c19440931a60654e2d0964e450d`. The reader counted 357 events, nine tools and 154 typed replies. Its JSON including the newline hashes to `8b46ac75848b8faaf1a115b1fdc9be1dab13063cb35974948f3d7a4851dba4db`. All ten tests passed for each of R6, R7 and R8 including substitution controls. R7 and R8 share the Inventory ELF hash but have distinct transcript and report pins.

Reacquire the full run from the exact source revision for process, state, binary and side-effect checks. From a clean checkout at the above source run the following with GitHub artifact read access.

```sh
set -eu
d=$(mktemp -d)
python3 -IB toolchain/cycle/measurement.py mcp 50761926451 7dde37421827058d57ae24aa291c838d573a4dab "$d/input" >"$d/mcp.json"
echo "6c70e945cd4fccb9bb8956623b0117e4bb5087a413f5a2fee4ddd08273778fed  $d/mcp.json" | sha256sum --strict -c -
```

The measurement binds artifact 17423073189 and its nested archive `70962e72ad04ffbec234352b434a374d7ac6bfe02a92655be0f77155de36df8f`. All 3,021 ledger entries matched on acquisition. Benchmark decisions and release authority require separate evidence.
