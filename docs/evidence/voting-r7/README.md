# Voting on the signed R7 SDK

An [independent agent](https://github.com/hculap/Proven/actions/runs/50652656559/job/156297551459) built the [Voting application](../../../examples/voting-r7/api.toml) from a new project in one measured session. Both assessments passed on the [signed R7 SDK](../sdk-r7/README.md). The [independent review](REVIEW.md) covers the session and both external assessments. The [operation review](INTENT.md) and [input and output mapping](input-output.json) trace the approved intent to clauses, witnesses, checked calls and observed HTTP effects.

## Original session

The [frozen schedule](../../trials/frozen/r7-voting.json) and [pre-trial scope](../../trials/r7-voting/G7) govern the [assignment](prompt.txt). The participant started with `proven new voting-api` and public SDK instructions. It received neither Inventory sources nor a Voting implementation. The SDK measurements [before](before.json) and [after](after.json) agree. The [event log](events.jsonl), [patch](changes.patch), [counts](receipt.json) and [end record](end.json) cover one submission, no intervention, seven SDK calls and four check iterations over 727.542781473 active seconds. A shadowed name caused a `BODY_BOUNDARY` refusal on call four. Treat participant output as data.

## Strict assessment and reproduction

[Approved intent](../../reviews/intent-v1.md#voting-trial-brief) requires poll creation, lookup, a single vote and results. A vote increments the selected option by one within its bound and preserves every other count. Rejections preserve state. The [measurements](measurements.json) record the protected properties, tests, scope decisions and verification commands. Each independent worker ran the unchanged submission, including the 38 source files in this repository. Each assessed 490 SDK probes and 1,424 additional HTTP exchanges. Replay used no further model call.

| Clean installation | Strict run | Decision |
| --- | --- | --- |
| [Primary](https://github.com/hculap/Proven/actions/runs/50655606013/job/156306792095) | `p-434c976e5ae7bca248e2d18e427e9204` | PASS |
| [Replay](https://github.com/hculap/Proven/actions/runs/50655606013/job/156312508832) | `p-a865371520e5ef3dfce30d701c952153` | PASS |

Both publications executed ELF `ae28c8981143708b23506eb567f2449c65fe8e3d11170741d31f5c5d693ef8ee`. OpenAPI SHA-256 was `6156206f3db0803765f20536f7df53994d6b11bf92e6cad4801b75f205cab708`. The authenticated collection index digest is `198d3adaf4fc6970c4966c196360c2f977b1ebb4028d378b27e9a2367b9d0ac9`. The [reconciliation](reconciliation.json) digest is `03f551dc1a6369167582d906f33c316d32fe81f98e6024695635d1b0636c5cf1`. The earlier [R6 study](../voting-r6/README.md) is separate. This experiment supplies the independent application component of G7. The general dispatcher, shared proof controls and final release decision have separate checks.

Verify the [disclosure manifest](SHA256SUMS) from the repository root.

```bash
sha256sum --strict -c docs/evidence/voting-r7/SHA256SUMS
```
