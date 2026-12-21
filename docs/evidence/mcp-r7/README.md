# R7 MCP observations

[Run 50646451912, first attempt](https://github.com/hculap/Proven/actions/runs/50646451912/job/156278038676) exercised five local stdio sessions on the Rust host built from `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. The [Python client](../../../tests/mcp/modern.py) used 2026-07-28 discovery. The [Node client](../../../tests/mcp/legacy.mjs) used 2025-11-25 initialization. The source-built host SHA-256 was `391c4d4a18dd6d99396cbc4b6292109f18f60c26b025e6ee584a0c4b1c5239bc`. The [signed R7 descriptor](../sdk-r7/descriptor.json) identifies the separate installed build from the same commit.

| Synthetic session | Recorded observations |
| --- | --- |
| [Modern reads](read/modern/messages.jsonl) and [legacy reads](read/legacy/messages.jsonl) | Both clients agree with the CLI on the description, contracts, goals, explanation and rejected report. The controlled reserve fault leaves V03 goal `returns-then-id-eq1-clause-balance` open. |
| [Granted operations](execute/modern/messages.jsonl) | Development checks, including the filtered CLI comparison, give no proof verdict. The strict proof, incomplete subset, full test and mutations identify the same run and ELF. |
| [Read-only controls](deny/modern/messages.jsonl) | Malformed frames, unrecognized methods, attempted permission changes, denied writes, stale or foreign identifiers and rate limiting all produce the expected refusals. Discovery recovers. |
| [Interruption](interrupt/modern/messages.jsonl) | The deadline and cancellation cases include busy responses followed by recovery. There is no late reply to the cancelled request. |

The [public reader](../../../tests/mcp/public_read.py) checks 357 records including four deliberately malformed inputs represented by length and digest. All 154 typed tool replies match their text representations. It compares five pairs of client reads and six CLI pairs. Each comparison preserves the artifact digests. Independent invocations have their own invocation ID and elapsed time. The read comparisons also allow distinct checker request IDs. Filtered checks have separate run IDs, verifier invocation IDs and state digests. Both state digests match their respective original `state.json` files.

All five catalogues agree with the nine input schemas and the output schema in [schemas-v1.json](../../mcp/schemas-v1.json), SHA-256 `1d12fa17974b06df9fb2bf6da2899c8bec09d4c359e53a79b1180e86966d656b`. The four modern discovery records also contain its error schema. The offline checks need Python 3.10 or later. Run them from the repository root.

```sh
(cd docs/evidence/mcp-r7 && sha256sum -c SHA256SUMS)
python3 -IBS tests/mcp/public_read.py --release r7 docs/evidence/mcp-r7
python3 -IBS tests/mcp/test_public_read.py --release r7 --root docs/evidence/mcp-r7 -v
```

The reader output including its final newline hashes to `4bd2dc8a6e5e35ddecc4ead22e30a097eb4a71968802927afa32e139bafbd8ce`. The default selector remains [R6](../mcp-r6/README.md). Each selector rejects the other run's files.

## Checks requiring the full archive

The [process observer](../../../toolchain/mcp/probe.py) recorded the client, server and two descriptor-based checker launches in the denial session. Its `deny/modern.exec.log` hashes to `5e98a8b9eb53ef1d2ed48ad2317aa53f02a7784c01b639bd8aee096334f72268`. The trace contains no compiler or application launch. The [execution observer](../../../toolchain/mcp/execution.py) recorded untraced positive launches. For Inventory run `p-fb1f3dcedf267caf4b9f1181c10c8e89`, the consumed proof receipt hashes to `822025a9f2d8bd298f7ec0ee3c706f9bb5a294343c6eb82db623b0202de702dd`. The verdict, publication and retained executable identify ELF SHA-256 `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. HTTP behavior remains tested. A transcript match alone cannot establish process behavior or authorize release.

The ten screened public files retain the original synthetic messages, discovery data, opaque identifiers and hosted paths. The [public checksum list](SHA256SUMS) has SHA-256 `a9a765cacd9a90579547f42348d1e1d38528b103caf894a5afb8d1be6631732d`. The [original ZIP](https://github.com/hculap/Proven/actions/runs/50646451912/artifacts/17375966784) has SHA-256 `5247e6c61176b00e0bf500aec9e7a729071c1e7be9dfc7fded8c882748d7f870`. Its `mcp.tar.zst` hashes to `78c9477b893f945be503532e18e63dd7099a3c5eb72607e290dd18d4a5a78f72`. The internal checksum manifest hashes to `80d8944b17527716bf9f219a3f1f0061bd7f2a229f757b4d9324768fe19006cb`. Reacquisition requires an authenticated controller and a new destination.

```sh
python3 -IB toolchain/cycle/measurement.py mcp 50646451912 \
  7401ad6ebaa7fc51324fbec66a004ba59309ebcb "$PWD/out/mcp-50646451912"
```
