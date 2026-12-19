# Inventory proof and caller review

**Static result.** The reservation and lookup source at
`fde5d63ec13358d0ff4ce4d8be118d2374dbebdd` expresses the reviewed
[§09 relation](../../Proven-PRD.md#09-formal-inventory-specification).
I found no change to the domain or outcomes. The raw Rattle/AnTT build,
verdict, execution and M-EXACT attribution are **pending**. This review
provides no owner approval or formal acceptance.

The [owner's decision](owner-decisions.md#domain-and-dependencies)
covers the logical model. The [PRD interface](../../Proven-PRD.md#072-programming-contract-and-openapi)
explains its concrete signatures. The two request fields travel in one
record. Lookup receives stock by value and supplies no replacement.
Its logical post-state is the input pair. Preserve that identity explicitly
in the dispatcher and shared relation.

## Input identity

| Reviewed input | SHA-256 at the reviewed revision |
| --- | --- |
| [Build rule](../../toolchain/m1/app/BUILD.bazel) | `08f3e29403542960ef0bf15dd7f4a045609576764dd5fa446fc791794a542324` |
| [Rattle caller and functions](../../toolchain/m1/app/src/main.rt) | `846e934d3f2c9dcb01d953e81e8935e80c6753ac96b2f80f914d6823e137b85e` |
| [Logical definitions](../../toolchain/m1/app/specs/Lib.antt) | `b855a5cd879974bd39da8e5a946f1db7c8e385741c15192df5bd74626daa25a1` |
| [Proof imports](../../toolchain/m1/app/proofs/Lib.antt) | `2424b0c1ff7beb7598c10cd1ad5c12ba502e3e56764f34bdae0fcb9377bf81a4` |
| [Independent oracle](../../tests/wire/oracle.py) | `53f804a5b7cef7de662925e4ccb38f059db3eae141c7aabd09d1f2a2cbb0fd0e` |

## Clauses and remaining obligations

Line numbers below refer to the Rattle and logical files in that revision.

| Scope | Static comparison | Evidence still needed |
| --- | --- | --- |
| V01 | `ValidStock` and `ValidNext` at specification lines 7–20 bound both natural fields by 1,000,000. The lower bound follows from the natural model. Rattle lines 27–34 require exactly valid stock and request. | Show the checked `valid` clause on every return. Reject even an intermediate definition that narrows the domain. |
| V02 | `Branch` at lines 24–32 ties each constructor to its precise guard. Known ID, sufficient stock and strictly positive balance are all absent from the preconditions. Rattle lines 38–59 select the key before subtraction. Equality takes the success path. | Bind both implications for all three cases. An exhaustive total result with the three pairwise disjoint guards forces the converse. Retain the checked case split or equivalent checked consequences so an always-reject implementation cannot pass. |
| V03 | `Debit` at lines 34–43 binds receipt ID and quantity, selected post-state and natural addition back to the original stock. Both successful updates return the new value. | Recover the precise `reserve.balance` goal for both keys, and reject M-EXACT on that obligation for key 1. |
| V04 and V05 | `Refusal` and `Frame` at lines 45–54 require whole-pair equality on both refusals. The two implications enumerate every distinct known key. Both apply on an unknown ID. | Check `reject` and `frame` with the actual enum constructors, early returns and record fields. |
| V06 | The domain uses u32 values with no narrowing. Each subtraction at Rattle lines 43 and 53 follows rejection of a larger quantity. The remaining value lies between zero and the original field. There is no machine addition in the balance clause. | Record the actual dialect, ordinary checked operator semantics, arithmetic goals, totality and checked body. The nominal u32 type alone cannot establish that subtraction is safe. |
| V09 | `Read` at specification lines 56–59 fixes ID and exact quantity on both found branches. The unknown alternative excludes both keys. The Rattle function at lines 62–75 admits all valid IDs. | Map `Lookup::MissingProduct` to the required `UnknownProduct`. Prove unchanged state through dispatch on found, unknown and invalid reads. Out-of-range fields must yield `Invalid` before any call. |
| V10 foundation | `initial` at Rattle lines 18–24 requires the exact seed and its invariant. Reservation supplies a candidate post-state invariant. | Check initialization and the shared relation and induction described below. A handful of chained calls cannot close V10. |

The initial [proof file](../../toolchain/m1/app/proofs/Lib.antt) selects
the upstream default tactic. It does not show which goals were generated
or discharged. Verify the generated type and constructor names, proof
dependencies and caller preconditions against the actual compiler.
In particular the calls on `partial.next`, `second.next`, `unknown.next`
and `high.next` depend on the proved output invariant.

## Caller compared with the independent oracle

I ran the approved oracle independently and compared the calls and checks
in [`main`](../../toolchain/m1/app/src/main.rt#L96) by inspection. These
are expected values. No row below establishes execution of the ELF.

```sh
python3 -IB tests/wire/oracle.py | sha256sum
```

Its output digest was
`e781abef80c319c27b5e09a7e86b05eeff3ff3006ecf241463f0a31c57dfeff1`,
matching [the experiment's pin](../../toolchain/m1/verify.py#L21).
I also evaluated `decide` for the post-update lookups. Each reservation
from the initial pair begins independently unless an earlier result is
explicitly used.

| Caller line | Stock before | Operation | Expected typed result | Stock after |
| --- | --- | --- | --- | --- |
| 99 | (10,4) | reserve (1,3) | Reserved (1,3,7) | (7,4) |
| 101 | (7,4) | read 1 | Found (1,7) | (7,4) |
| 102 | (10,4) | reserve (1,10) | Reserved (1,10,0) | (0,4) |
| 104 | (10,4) | reserve (2,4) | Reserved (2,4,0) | (10,0) |
| 106 | (10,0) | read 2 | Found (2,0) | (10,0) |
| 107 | (10,4) | reserve (2,5) | InsufficientStock | (10,4) |
| 113 | (10,4) | reserve (3,1) | UnknownProduct | (10,4) |
| 119 | (10,4) | read 65535 | MissingProduct | (10,4) |
| 123 | (0,1000000) | reserve (2,1000000) | Reserved (2,1000000,0) | (0,0) |
| 125 | (0,0) | reserve (1,1) | InsufficientStock | (0,0) |

`paid`, `stocked` and `main` use runtime comparisons and nonzero error
returns. A proof of totality of these functions does not prove that the
caller returns zero. Require a zero exit from the independently matched
published file. These comparisons cover the §09 examples. They do not
replace testing the full independent corpus or checking witnesses in AnTT.

## Dependencies for V07–V10 and SI02

1. Protect the record types, bounds, constructors, initialization and
   decision, balance, refusal, frame and lookup predicates together with
   their imports. V07 must distinguish incomplete shape, missing fields,
   out-of-range candidates and concrete values. Prove exact acceptance
   and preservation of both values, including rejection of ID 3 with
   quantity zero before classifying a product.
2. Define one independent `Step` over the recognized command, input
   stock, result and next stock. Include invalid commands and errors,
   exact reads and both lookup decisions, and all three reservation
   outcomes. Instantiate the read-only T13 addition only in its
   preapproved overlay. Relate every V08–V09 dispatch branch to this
   definition and require the precise validated direct call arguments.
   The caller cannot supply a new state on a read, invalid input or
   rejection. Check the sole commit separately in the actual loop.
3. Derive invariant preservation from the transition cases. On success
   the natural sum bounds the selected post-state by its old value and
   the frame preserves the other bound. Equality of states suffices for
   every other step. Do not insert post-state validity as an independent
   premise of `Step`. Induct over an arbitrary finite chain, including
   the empty chain and the initial-state instance. Require a production
   consumer of the exact induction theorem. Removing it must fail the
   real non-test verification.
4. For [SI02](../POC-TRUST-SCOPE.md#si02--demonstrate-that-required-cases-can-occur),
   check concrete witnesses of the protected premises and exact decision
   for each business alternative, using the same definitions as the
   executable proofs. Cover both successes, both refusals, both found
   reads and the unknown read. Check the seed invariant. Include the
   adjacent boundary examples in [the intent review](intent-v1.md#original-inventory-and-isolated-t13)
   and the invalid typed candidates in the validator layer. Preserve
   post-state and receipt equality. Malformed bytes remain in wire tests.
5. To claim reachability, provide finite traces of that same `Step`
   from (10,4). The pair (0,1000000) is an arbitrary invariant state.
   No allowed operation increases the second stock from 4 to 1000000.
   A reachable zero pair can instead be demonstrated by exact depletion
   of product 1 followed by exact depletion of product 2. Include
   rejection at zero. Keep the high-bound witness separately.
6. Require the checked witness bundle in the actual production closure.
   Isolate contradictory bounds, a precondition excluding exact
   depletion and a missing decision branch. Require precise diagnostics,
   an unchanged positive control and preserved raw logs. An open goal
   or timeout cannot prove impossibility.

## Mutation and release evidence

The [M-EXACT edit](../../toolchain/m1/verify.py#L18) targets only the
successful ID 1 subtraction. The independent witness from (10,4) with
(1,3) requires (7,4). The faulty result would leave 10 and require
13 = 10. Preserve the single edit and unchanged proofs. Require source
parsing and typing followed by an identifiable non-test AnTT rejection
of the balance obligation. A failing build exit alone is insufficient.
Classify a broken record or syntax failure as INVALID and ambiguous
attribution or infrastructure failure as ERROR. Do not execute the
mutant. Rebuild and run the unchanged positive control separately.

Check actual full-program proof actions, verdict, publication, executable
identity and independent run logs under [§15.2](../../Proven-PRD.md#152-ci-and-strict-mode-enforcement).
Record the scope and assumptions per claim. A successful M1 caller
would still leave the generated dispatcher, production loop, mutation
coverage and release acceptance to be demonstrated on their own inputs.
