# R6 MCP observations

[Hosted run 50619920740](https://github.com/hculap/Proven/actions/runs/50619920740/job/156194986657) at `1a53a8080ed430ce8c06d67e3b5db7a8bc93a906` exercised the real source-built Rust host on loopback. Five sessions passed. The two clients are [Python](../../../tests/mcp/modern.py) using 2026-07-28 discovery and [Node](../../../tests/mcp/legacy.mjs) using 2025-11-25 initialization. The [v1 input, result and error schemas](../../mcp/schemas-v1.json) hash to `1d12fa17974b06df9fb2bf6da2899c8bec09d4c359e53a79b1180e86966d656b`. All five catalogues match the same nine input schemas and output schema. All four modern discovery responses expose the exact error schema.

| Client or control | What the records establish |
| --- | --- |
| [Modern reads](read/modern/messages.jsonl) and [legacy reads](read/legacy/messages.jsonl) | Both returned the same structure, trusted contracts, current goals, mapped explanation and identified rejected report. The open V03 goal is `returns-then-id-eq1-clause-balance`. Direct CLI replies agree. |
| [Granted execution](execute/modern/messages.jsonl) | Check, filtered check, strict proof, diagnostic subset, full test and isolated mutations. Filtered checks through CLI and MCP agree on all six artifact digests and carry no verifier verdict. The subset remains incomplete. The last three actions use the proof's exact run and ELF. |
| [Read-only denials](deny/modern/messages.jsonl) | Malformed data, unsupported requests, arbitrary method, paths, commands, credentials, approvals, policy, permissions, denied writes, stale and foreign inputs, rate limiting and recovery. No grant in a request can authorize execution. |
| [Interruption](interrupt/modern/messages.jsonl) | Timeout, busy, cancellation without late delivery, ping and recovery. Releasing the client does not free the worker until the action stops. |

Run these commands from the repository root. The [independent reader](../../../tests/mcp/public_read.py) pins each file and checks the raw frame digests, including four malformed frames represented by digest and length. All 154 typed text and structured replies agree across 357 captured records. The comparisons exclude distinct invocation IDs and elapsed times, independent checker request IDs for reads, and for separate filtered checks the run ID, internal verifier invocation and state record digest. Both state records have different real hashes in the [original archive](https://github.com/hculap/Proven/actions/runs/50619920740/artifacts/17364322563). Everything else in each compared reply must match.

```sh
(cd docs/evidence/mcp-r6 && sha256sum -c SHA256SUMS)
python3 -IBS tests/mcp/public_read.py docs/evidence/mcp-r6
python3 -IBS tests/mcp/test_public_read.py --root docs/evidence/mcp-r6 -v
```

The inventory run `p-f958e56ced5b9caed9dbe40be420539f` used ELF `b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3`. The [probe](../../../toolchain/mcp/probe.py) observes every exec in negative sessions. The denial trace includes the client, the server and two descriptor-based checker launches. Its digest is `ab48dd969ef375bcd8aef4417f0094462a5466b8acbfa444ac438cd27d04bd17`. No compiler or app ran there. The execution session used [untraced production observations](../../../toolchain/mcp/execution.py) with proof receipt `e5d5ae539aaa1cadd0abb0c98b61b14aa6921c4c70622825d761a779d47b709c`. Process assertions require the full hosted evidence. HTTP byte behavior is tested.

The public files are the ten independently screened traces and catalogues of synthetic requests. Opaque run identifiers, negative fixtures and ephemeral hosted module paths remain intact. No private sessions, authority files, runtime trees or environment dumps are included. `SHA256SUMS` hashes to `3275825794d97e863049c45b59644481e58e358b80982aeea6805ddd1fd260b0`. The original ZIP hashes to `73abc7843e977974c4d2e795521eb2a7df2b6af2514aa580acadc9bb10f4aaf6`, its `mcp.tar.zst` to `bc82f3ee3028ea4bb497f334537f824e355c278e00d57852fca3dd98c2d8b20f`. Reacquire on a clean controller using the pinned Git object and an unused absolute destination.

```sh
python3 -IB toolchain/cycle/measurement.py mcp 50619920740 \
  1a53a8080ed430ce8c06d67e3b5db7a8bc93a906 "$PWD/out/mcp-50619920740"
```

Host SHA-256 `68fdf9b6d92efe191a8a0463a425ca84c4e2683b6130e4c274f0e580fedd45c7` identifies the source-built executable with development checks enabled. The [signed package](../sdk-r6/README.md) has its own build identity and [installed controls](https://github.com/hculap/Proven/actions/runs/50619066562). The [earlier run](https://github.com/hculap/Proven/actions/runs/50614989756) failed the live executable identity comparison at the first wire readiness probe. The underlying cause is undetermined. The successful repeat kept that guard intact. Neither these protocol controls nor an earlier failed run establish a final release verdict.
