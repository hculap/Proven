# Read a failure

Identify the revision, input hashes, command, run and tool. Use `--json` to preserve typed fields. Reopen a result with its exact ID. Compare `out/RUN/report.json` and `out/RUN/report.md` and resolve log references relative to that run. Preserve the refusal location returned in `data.refusalRoot` when a damaged or foreign directory cannot be trusted.

| Exit | Response |
| --- | --- |
| 0 | Check scope, completeness and freshness. A successful diagnostic check has no publication. |
| 2 | Correct the invocation, declaration or syntax at its mapped location. |
| 3 | Identify a changed protected dependency, grant, unknown run or mixed artifact. Return to verified inputs. Obtain a fresh external review if required. |
| 4 | Inspect the precise obligation and context. Determine whether the implementation violates an approved case, or a fact is missing in the proof. |
| 5 | Compare the test observation with its independent expectation or inspect the surviving mutant and positive control. |
| 6 | Check environment, interruption, compiler status, diagnostic completeness and unrecognized tool output. An infrastructure failure cannot kill a semantic mutant. |

## A real missing proof term

In a controlled disposable starter the development verifier reported `this hole needs` in `proofs/Lib.antt` at line 9, column 41. The declaration specifies `needs.initial-returns-clause-examples-goal`. The context names `known`. The expected type combines the initial invariant and an equality on the greeting bytes. This is a hole in the proof of `initial-returns-clause-examples`. The compiler has supplied no counterexample.

Inspect `specs/Witnesses.antt` and verify that the checked term `specs.witnesses` has exactly that type. On the reviewed starter, restore the right-hand side of the proof.

```text
initial-returns-clause-examples known = specs.witnesses
```

Run `proven check --only initial --json`, the unfiltered check and then the full procedure in [the common skill](../SKILL.md). Removing a term altogether can let automatic search solve the same goal. Do not treat silence as evidence of a particular proof mechanism.

## Evidence limits

Keep unknown locations and unrecognized messages explicit. Trust a counterexample only after reproducing a discrepancy against the independent rule. A raw HTTP observation demonstrates behavior of specific bytes on the measured executable. The typed proof begins after the parser. Distinguish a proof failure, an invalid edit, a tool problem and a confirmed semantic rejection. Read the guaranteed properties, assumptions and exclusions in both report views before making a claim.
