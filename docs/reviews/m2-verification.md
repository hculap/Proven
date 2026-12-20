# Independent review of the generated Inventory caller

**M2 has a full native verdict for the small typed caller.** The inspected
clauses implement V07–V10 at the typed boundary. The recorded controls
reject an argument substitution and a skipped lower bound. Keep SI02,
SI03, complete T03, M-BIND, the service verdict and the G7 application
binding open for this revision.

## What was checked

The [caller lock](../../toolchain/cycle/caller2.lock.json) fixes
[gh-50558184756-1](https://github.com/hculap/Proven/actions/runs/50558184756)
at `073e6f61330a09fd63cc2acfc32b583adc966c8b`. I replayed the evidence
offline against that pin, inspected the actual generated code, formulas,
test caller, action binding and isolated changes. No downloaded executable
was run during this review.

```bash
python3 -IB toolchain/cycle/caller2.py out/input/50558184756/review
```

Paths below are relative to `out/input/50558184756/review/evidence/m2`.
`app/binding.json` records invocation `a412bbb4-347d-44b2-a392-504eada64330`
for `//app:inventory`. Bodies, both theorem actions, verdict and publication
executed successfully without local action cache hits. The library used the
authenticated upstream inputs and retained the recorded core, alloc and std
exclusions. The axiom list is empty. The verdict payload, publication and
archived ELF share SHA-256
`d30a415dd7d7e083bfa4e286b9b8e50e120a84412944a756c37448f4430ac1ad`.
`app/execute.command.json` and `app/execute.exit` record the launch of
that caller and exit zero. The test theorem action alone would give no
evidence of executing the tests.

The full directory `T02/identical/1/output` is byte-identical to
`out/input/rust/reports/b07-001227-458724588/T02/identical/1/output`
by recursive comparison. Its `app` also matches `inputs/app`. I sliced
the half-open byte spans in `sources.json` independently and compared
both bytes and SHA-256 against the [Inventory source](../../examples/inventory).
All five assembly entries agree. The relevant generated hashes come from
`observation.json` and the replayed file set.

| Generated file | SHA-256 |
| --- | --- |
| `app/src/main.rt` | `24dfd085dc0795223cedfe38fb005774e75a79a7b7ec773a651c11289d075976` |
| `app/specs/Lib.antt` | `b163b6e2b9afd7e9c4aaadcdb2cc94bd3dc70f8a9e495555237832f1656e0331` |
| `app/proofs/Lib.antt` | `3c0279a0bade30eebddf4bb8d02c22f7dd266ec9fe51f1ac740f424cbd114ebe` |
| `bindings.json` | `d32c7fad18047f46c8b0d47de779efbaa2c60616ac135fd73448e2b010c88536` |
| `sources.json` | `39c76c90368eac5b05a7a59d2b05ad0d2c5d797b965c5a40e9876176936f925e` |

This fixes the review to one generation. For example, the later
`examples/inventory/policy/unit.json` in `733e6dc` is outside that capture.
Rebuild after adding witnesses, policies, generator changes or the HTTP loop.

## SI01 and the actual claims

The [owner's decision](owner-decisions.md) covers [PRD §09](../../Proven-PRD.md#09-formal-inventory-specification)
and [operation intent](intent-v1.md) at `5a6e00d`. I traced the base
Inventory decisions to this generation. The owner approved meaning.
The installed baseline and later revisions retain their own review duties.

Here **R** means generated `app/src/main.rt`, **S** means
`app/specs/Lib.antt` and **P** means `app/proofs/Lib.antt`. S1–6 imports
native naturals, logic, paths, booleans, lists and the corresponding
generated Rattle types. P1–6 binds the current target's needs, specs and
default automation.

| Obligation | Evidence and consequence |
| --- | --- |
| V07 | S8–33, 92–100, 111–119 and R108–117, 155–167. A closed candidate must contain numeric fields. ID is in [1,65535] and quantity in [1,1000000]. Missing and invalid fields have empty admission. `Accept` requires equality to the original number for every field. `Bad` refutes readiness. Total case analysis therefore gives both directions, including exact preservation at the limits. |
| V08 | R119–153, 169–195 and S35–73, 121–136. The only domain premises are valid stock and a valid request. The disjoint `Branch` cases handle unknown product, known excessive quantity and known sufficient stock including equality. `Debit` fixes all receipt fields and the natural-number sum. `Refusal` and `Frame` preserve both fields on rejection and the other field on success. A debit follows the bound check in each product branch. The accepted call at R186 passes the validated request. Only `Reserved` commits. |
| V09 | R93–106, 176–181 and S75–78, 102–109. A valid known ID returns its own ID and exact stock, including zero. Only IDs outside the known pair can return `MissingProduct`. The branch at R179 passes the validated ID. Every read fixes both fields and clears commit. |
| V08 and V09 invalid branches | S106–109, 129–136 and R176–192. `NoCall` represents typed invalidity, requires non-readiness, unchanged stock and no commit. The opposite operation's effect implies false. Validated types at the direct calls discharge the handlers' premises. The text contains one direct call per accepted branch. `Step` alone cannot distinguish a duplicate pure call or a different symbol with identical behavior. |
| V10 | R3–13 and S80–90, 138–168. `initial` proves validity and the exact seed (10,4). The preservation proof derives the new bounds from natural debit, refusal and frame without assuming `ValidNext`. Each edge carries these facts to the same `Step` as dispatch. `Run` chains the actual after-state. Induction uses identity for the empty list and preservation followed by the tail for a nonempty list. P8–9 supplies `specs.history` to the production obligation `initial-returns-clause-history`. |

The evidence begins at `Field` and `closed`. Parsing, duplicate detection,
method selection, response codes, serialization and actual writes to
process state require linked program evidence. `bindings.json` also names
`inventory::health` and `inventory::openapi`. Neither is a defined endpoint
in this caller. The file names alone cannot attest those routes. This module
has its own `Step` and imports no application instance of
[Generality](../../framework/specs/Generality.antt). G7 requires a separate
connection to the actual declarations, projection, validators, route plan,
handlers and invariant.

## Controls and independent boundary checks

`guard.diff` deletes only the quantity lower bound at R164. For ID 1
and quantity 0, the resulting accepted value violates S16–22 and S115.
`guard/build.log` records the zero witness and `validate_reserve` failing
`returns-clause-input` at line 166. `swap.diff` changes the argument at
R179. A read of ID 1 from (10,4) would return ID 2 with 4 units while
the transition still records ID 1. `swap/build.log` records `dispatch`
failing `returns-clause-step` at line 194. The latter example is my
counterexample from S75–78, separate from the compiler diagnostic.
[Replay](../../toolchain/cycle/caller2.py) checks exact diffs, phases,
goals, log bindings and distinct invocations. Both failed theorem builds
remain isolated from the accepted program.

**M-BIND remains open.** The swap keeps the same target. Use an
independently reviewed, behaviorally equivalent second symbol. Keep
arguments, clauses and body meaning fixed. Require the independent
symbol and edge audit to reject the changed call. Include an unchanged
rebuild under the same test procedure. Keep the guard, value swap and
balance mutation separate under [§15](../../Proven-PRD.md#15-testing-and-verification-strategy).

**SI02 remains open on this capture.** R197 onward and
[the caller source](../../examples/inventory/tests/caller.rt) compare
actual results and return status codes. Totality and discharged call
premises do not prove that these helpers return zero. Preserve the observed
exit as execution evidence. Require concrete AnTT inhabitants of the
protected domain and each decision, in the production proof closure.
For statements about reachability, require `Run` from the exact initial
state with the same `Step`. Use the following independently derived
expectations from §09 and the approved intent when checking witnesses.

| Starting state and input | Required observation |
| --- | --- |
| Independent starts (10,4), ID 1, quantities 3, 9, 10, 11 | Leave respectively 7, 1, 0, 10 in the first field. Only 11 refuses as insufficient. The second field stays 4. |
| Independent starts (10,4), ID 2, quantities 3, 4, 5 | Leave 1, 0, 4 in the second field. Only 5 refuses as insufficient. The first field stays 10. |
| From (10,4), reserve (1,10), read 1, reserve (2,4), then reserve (1,1) | Reach (0,4), read ID 1 at zero, reach (0,0), refuse without changing (0,0). This is one chained history. |
| ID 3 or 65535, read or reserve quantity 1 | Valid unknown product. No change or commit. Known IDs 1 and 2 read their respective stocks. |
| ID 0 or 65536, quantity 0 or 1000001, missing, invalid or unclosed candidate | With the other required fields valid, each gives `NoCall`, no commit and both fields unchanged. Check invalidity before unknown-product handling. |
| Arbitrary valid state (0,1000000), request (2,1000000) | Successful exact debit to (0,0). This state cannot be reached from the seed by these rules because each field can only decrease or stay fixed. |

Retain an unchanged passing control. Separately contradict the bounds,
exclude exact depletion as a premise and remove a required decision.
Require the specific policy or witness failure for each edit and inspect
the failed premise or goal. Exercise removal of V10 and omission of a
clause in T03. A timeout gives no evidence about satisfiability.

### Later witness source

I separately inspected `6b4b72bef0739fcf99ac78ab59bd052acba2b55f`.
The [witness module](../../examples/inventory/specs/Witnesses.antt) there has
SHA-256 `878b738ab55aabc43ff90d24ffce7fb0f4fce772cfaad9817a86d1574ac6dbf9`
from the Git blob. Its `Coverage` constructs concrete `Run` obligations
over the generated relation. The seed histories cover both products,
both sides of equality, both refusal variants, known and unknown reads,
invalid reserve and lookup, reads following partial and exact depletion,
and zero stock. The maximum-stock case has its own validity premise.
These stated outcomes agree with the table above. The longer chained
history in the table is an additional review example.

[Stock.rt](../../examples/inventory/state/Stock.rt) adds `sample_seed` and
`examples` clauses. [Lib.antt](../../examples/inventory/proofs/Lib.antt)
supplies `specs.witnesses` to `initial-returns-clause-examples`.
[The generator](../../tools/proven/src/generation/typed.rs#L536) appends
the witness source after preservation. This is the intended positive
dependency. The original M2 verdict predates it. Check the new generated
source, concrete proof actions, verdict and isolated negative controls
before crediting SI02.

### Semantic changes

**SI03 remains open.** Compare against an independently frozen revision,
including imports, generated edges, permission classes and approved
review identities. An exclusive success rule replacing the inclusive
one, with refusal adjusted to cover equality, would change (10,4) and
(1,10) from a receipt with zero left to refusal with 10 left. Changing
only the success predicate would leave equality with no allowed outcome.
Exercise both the affected obligation and a changed transitive definition.
Reject local self-approval and semantic edits before accepting any proof.
Record moved, added, removed and unresolved items separately. This
technical review grants no authority to alter those rules.
