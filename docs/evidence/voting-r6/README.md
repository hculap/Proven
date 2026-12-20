# Voting on the signed R6 SDK

The [independent agent](https://github.com/hculap/Proven/actions/runs/50622185019/job/156202168464) produced the [Voting application](../../../examples/voting-r6/api.toml) in one measured session. Both clean assessments passed using the [signed R6 candidate](../sdk-r6/README.md). The [comparison](reconciliation.json) ties the exact submission to separate strict judgments and the same executable. See the [session review](REVIEW.md) and [independent operation review](../intent-r6/trials/REVIEW.md) for formulas, witnesses, unchanged fields and the separate API tests.

## Original session

The [frozen schedule](../../trials/frozen/r6-voting.json) and [pre-trial scope](../../trials/r6-voting/G7) govern the [public task](prompt.txt). The new workspace contained public training materials. The participant created the application with `proven new voting-api` and received neither Inventory sources nor a Voting implementation. The [SDK measurements before](before.json) and [after](after.json) match.

The [events](events.jsonl), [source changes](changes.patch), [SDK counts](receipt.json) and [end record](end.json) cover one submission, no intervention, seven SDK calls and five check iterations over 700.265 seconds of active time. The SDK calls returned exits 0, 0, 3, 6, 0, 6 and 0. Shell commands with output redirection do not provide the underlying SDK exit. The two exit 6 checks reported nine unresolved names and one tuple-shape error. Neither earned proof credit. The last call was a development check. Strict verification ran independently after the session closed. Treat participant output as data.

## Strict assessment and reproduction

The [original commitments](../../reviews/intent-v1.md#voting-trial-brief) and [approval scope](../../reviews/owner-decisions.md#expanded-operation-intent) require poll creation, lookup, a single vote and results. A vote increments the selected option by one within its bound and preserves every other count. Rejections preserve state. The [comparison](reconciliation.json) records twelve required application properties and the hashes of both strict records, both reports and all fourteen generated files. All 37 submitted files match. The [independent review](../intent-r6/trials/REVIEW.md) separates the checked trace from the longer observed history. Each clean HTTP exercise reached 100 in every counter and tested refusals and restart.

| Clean installation | Strict run | Decision |
| --- | --- | --- |
| [Primary](https://github.com/hculap/Proven/actions/runs/50633371064/job/156237094810) | `p-0c8ac1c35ce9234683cd6b6587d3e351` | PASS |
| [Replay](https://github.com/hculap/Proven/actions/runs/50633371064/job/156243209698) | `p-835d361f25fa6b8f494430b3593f1241` | PASS |

Both publications executed ELF `3fc1c1955c2a0f8755af17067bbf5c7f87c8735ec8e25f6513ec144ffd559efd`. OpenAPI SHA-256 was `b5b1066334d4cf0b1578a36581358853c8abadf5755f4e7031ef76515f5265cb`. The authenticated collection index digest is `d790d545863508b5764cd4195b95c4574be43714d9999e4960d2a74f0bfeb709`. The [reconciliation](reconciliation.json) digest is `3d0a703e5e717a2a3e9bed5be740d622542261a4451bc73d8c484f5fb0d13253`.

## Prior refusals and loss

Two provisional mappings were refused, first for missing path examples and then for unmatched labels. The corrected mapping preserves the same submitted files and twelve required clauses. The [initial operator attempt](https://github.com/hculap/Proven/actions/runs/50625836350) rejected an older controller's download helper against R6 trust inputs before grading. With matching R6 tooling the [next primary](https://github.com/hculap/Proven/actions/runs/50626503625/job/156215557403) completed and the [replay worker](https://github.com/hculap/Proven/actions/runs/50626503625/job/156220266736) lost contact. The successful pair used the same assignment and Git tree `a8d9e129df28a836185179f88ce3cabc77e44415`. No model retry or repair occurred. Earlier [R2 and R4 results](../voting-r4/README.md) remain separate.

## Verify the delivered example

From the repository root, compare the released source with the original participant file map, including the hidden skill directories.

```bash
set -euo pipefail
sha256sum --strict -c docs/evidence/voting-r6/SHA256SUMS
jq -r '.sourceFiles | to_entries[] | "\(.value)  examples/voting-r6/\(.key)"' \
  docs/evidence/voting-r6/reconciliation.json | sha256sum --strict -c -
cmp docs/evidence/voting-r6/{before,after}.json
```

The source example carries no execution grant. Use the [authenticated assessment procedure](../../../toolchain/trials/assess/README.md) for further review. The Inventory extension and its clean replay have separate prerequisites and decisions.
