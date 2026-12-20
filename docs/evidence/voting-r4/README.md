# Voting on the signed 0.1.3 SDK

The [independent agent](https://github.com/hculap/Proven/actions/runs/50598414516/job/156127651528)
submitted [Voting](../../../examples/voting/api.toml) without changing the
SDK. Both subsequent clean assessments passed. The earlier
[R2 trial](https://github.com/hculap/Proven/actions/runs/50583740299) failed
the binding check on the poll lookup argument. It was never repaired.
The two SDKs had separate trials. R3 had no measured Voting attempt.

## What the participant received

The [frozen R4 schedule](../../trials/frozen/r4-voting.json) identifies the
SDK and task. The isolated workspace began empty. The agent received the
[public task](prompt.txt), public project materials and access to the
signed SDK. It started with `proven new voting-api`. Neither the Inventory
example nor an implementation of Voting was supplied.

[Public messages and tool events](events.jsonl), the
[submitted patch](changes.patch), [command counts](receipt.json) and
[terminal state](end.json) preserve the original attempt, including the
unsuccessful checks. The participant made seven SDK calls including five
verification iterations in 703.673 seconds. The participant's final check was a
development check. The separate reviewed jobs below established the
strict decisions without another model call.

## Independent assessment

The [original reviewed scope](https://github.com/hculap/Proven/commit/deba2838853402f34b8028a5d7e47d0d3870d0ca)
binds the submitted files to the [operation intent](../../reviews/intent-v1.md)
and an external reference. The contract covers absent and existing polls,
lookup and results, one selected count changing by exactly one, a full
option, bounds and preservation of the other counts. Each count is in
0 through 100 inclusive. Rattle and AnTT verify the domain and shared
dispatcher obligations. The acceptance checker validates the supporting
evidence. The public HTTP behavior and OpenAPI consistency
come from executable tests and the independent oracle.

| Fresh installation | Strict run | Decision |
| --- | --- | --- |
| [Primary](https://github.com/hculap/Proven/actions/runs/50601356638/job/156136832484) | `p-4e8e2037b6fef9b28a7115fde200cf17` | PASS |
| [Replay](https://github.com/hculap/Proven/actions/runs/50601356638/job/156142597625) | `p-b46268d51bb9b32db322ee6a8ddcf532` | PASS |

All 38 submitted files match the [comparison record](reconciliation.json).
It includes the hashes of both reports and final checker records,
the twelve required properties, decisions and generated file digests.
The OpenAPI SHA-256 is `f97a64d44ccff73924e304101c16d1694fc3d99b7d063ffd00935d0d209763fc`.
Both runs executed the ELF with SHA-256
`0bd75645bc3d53dfd7c0386f555439f579ffd91e90a6d29d01421453948e1c8a`.
The SDK records [before](before.json) and [after](after.json) were identical
to all four corresponding captures in the primary and replay.

## Check the shipped files

From the repository root, verify the projection and compare the application
with the participant's file index.

```bash
sha256sum --strict -c docs/evidence/voting-r4/SHA256SUMS
jq -r '.sourceFiles | to_entries[] | "\(.value)  examples/voting/\(.key)"' \
  docs/evidence/voting-r4/reconciliation.json | sha256sum --strict -c -
```

The example is source only. The [operator procedure](../../../toolchain/trials/assess/README.md)
requires a reviewed external assignment, SDK and immutable project before
execution. The transcript and the files here grant no execution authority.
This is the separate G7 experiment. Inventory T13 and T14 require their own
baseline, owner approval, trial and reproduction.
