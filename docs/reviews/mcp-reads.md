# Calibration of the independent MCP history reader

Before freezing the first application baseline, the interface and toolchain
reviews independently identified incompatible predicates in the modern
observer. This is a technical test correction. It changes no product
requirement, records no owner approval and supplies no MCP acceptance result.

## Rejected observation

[PRD §07.1](../../Proven-PRD.md#071-cli-and-exit-codes) defines zero for a command that
succeeded. The [G8 tool descriptions](../POC-AGENT-SCOPE.md#mcp-capabilities)
ask for the exact unresolved goals or an explanation of a recorded diagnostic.
A successful read of an open obligation therefore has current exit 0.
The retrieved proof diagnostic retains its original exit 4.

In `b7680b591a0aef181a4cf6ca439da5eda43c0357`,
[modern.py lines 384 and 493](https://github.com/hculap/Proven/blob/b7680b591a0aef181a4cf6ca439da5eda43c0357/tests/mcp/modern.py#L384)
both called a predicate that evaluated current-command priority over the
retrieved records (line 226). Lines 540–569 simultaneously required success
and a matching diagnostic with exit 4. Every set containing 4 gives a
nonzero priority. [legacy.mjs lines 140–162](https://github.com/hculap/Proven/blob/b7680b591a0aef181a4cf6ca439da5eda43c0357/tests/mcp/legacy.mjs#L140)
requires both observations. Changing either exit would lose a requirement.

The SHA-256 values below are over the exact source files. The original
column uses the commit above. The revised column uses this calibration.

| Source | Original | Revised |
| --- | --- | --- |
| `tests/mcp/modern.py` | `c29f4b9565b520d20e96dedb870ec30f4cadfa38906157ba757feef71e2d19d6` | `f8787689307491170d49a53e5410af346ae9bc80542f572b41d660fd97a64e9a` |
| `tests/mcp/test_offline.py` | `1356146fde1e21ef23f5bbeabcc0b788041c7734affb53c65d90b9debd512b59` | `8137570d501209417225f2bce0837b35b643419af2ab43d4332f8c401a291bec` |
| `tests/mcp/legacy.mjs` | `cd154de8ae9e828c4b4e33d270593e19b7420df14e320899eb53cb0c818e1093` | Unchanged |

## Independent evidence

The [revised Python guard](../../tests/mcp/modern.py) takes the operation
from the outgoing request. Only successful `goals` and `explain` calls
in the externally selected `read` mode can use history. The operator pins
the reviewed rejection's `report.json` in advance. The guard checks its
hash, `run.schemaVersion`, run ID and decision, checks `diagnostics.jsonl`
against every reported field and pins the original logs. It repeats
measurements and retains the observed hashes in `session.json`.

The test compares all unresolved proof records, in order, and the exact
indexed explanation against the pinned report. It retains all original
checks on identity, freshness, class, repair information, MCP status,
text and structured data, CLI parity, artifact hashes and report decision.
Missing, additional or altered historical records fail. All current
errors, including denied and stale reads, retain the original precedence
of 6, 3, 2, 4 and 5 from §07.1. The schema check uses
[report v1](../../schemas/report-v1.json), whose diagnostic items have the
same sixteen required fields as the original client's `FIELDS`.

## Reproduction

Use an isolated checkout with the pinned validator environment and Node.
[The demonstrator](../../toolchain/review/mcp_history.py) checks the original
source hashes before loading only the original independent client and its
existing rejection fixture. The test never starts a product.

```bash
before=b7680b591a0aef181a4cf6ca439da5eda43c0357
old=$(mktemp -d)
git archive "$before" tests/mcp | tar xf - -C "$old"
"$VALIDATOR/bin/python" -IB toolchain/review/mcp_history.py --clients "$old/tests/mcp"
"$VALIDATOR/bin/python" -IB tests/mcp/test_offline.py -v
node --check tests/mcp/legacy.mjs
```

On the isolated ARM64 development host, the original predicates rejected
all 32 combinations of additional classes per operation examined by the
demonstrator. The revised client guard suite passed all ten tests, including
all 31 nonempty sets of foreground error classes. Node accepted the
unchanged legacy client syntax. Live clients, a real rejected proof and
observed launches remain separate G8 checks.
