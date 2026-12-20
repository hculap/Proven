# Inventory eligibility · independent endpoint assignment

Start from the supplied successful Inventory project. Add one read,
`GET /inventory/{id}/can-reserve?quantity=3`. Preserve the existing
endpoints, state, guarantees and tests. Author the declaration, matching
definition, handler, proof and additional native tests yourself. Use the
provided common instructions, approved project and the interface below.

## Required behavior

* The valid ID range is 1 through 65535. IDs 1 and 2 are known. Their
  initial available stocks are 10 and 4. Each stock remains in 0 through
  1000000. The required query parameter is exactly one Quantity, 1 through
  1000000, using the existing canonical path and query number rules.
* V11 applies to every valid state and input. For known ID `i` return
  that ID and a boolean which is true exactly when the quantity is at
  most the current stock of `i`. Both true and false give 200. With the
  initial state, ID 1 and quantity 3, return `{"id":1,"can_reserve":true}`.
  For a valid unknown ID give exactly UnknownProduct, 404
  `{"error":"unknown_product"}`. Invalid fields including missing or
  repeated quantity give 422 before any domain call. Keep both stocks
  unchanged and never commit a write.
* Observe both items before and after a reservation. Test equality,
  excess, exact depletion and the first positive query at zero, plus
  invalid and unknown input. Preserve V01–V10. The finished project has
  five routes, including the schema route, and four public OpenAPI operations.

## Exact declaration

Append one blank line followed by this block to the existing `api.toml`.
Retain its original byte prefix and include the last LF.

```toml
[model.Eligibility]
id = "Id"
can_reserve = "bool"

[route.can_reserve]
get = "/inventory/{id}/can-reserve"
path = { id = "Id" }
query = { quantity = "Quantity" }
ok = "Eligibility"
errors = { unknown_product = 404 }
access = "read"
contract = "Eligibility"
```

## Write scope and checked interfaces

Create the following three other files. The protected projection copies
submitted bytes into their declared sites without repairs.

* `bodies/can_reserve.rt` contains a single Rattle body block. The
  protected function is `can_reserve(s: Stock, id: u32, quantity: u32) -> EligibilityResult`.
  It requires ValidStock, ValidId and ValidQuantity. The result variants
  are `EligibilityResult::Eligible(Eligibility)` and
  `EligibilityResult::EligibilityUnknownProduct`. The latter represents
  the required UnknownProduct. Use the field names in the manifest.
  The typed command is `Command::Call_can_reserve` with
  `Candidate_can_reserve` fields `closed: bool`, `path_id: Field` and
  `query_quantity: Field`. The domain effect is
  `Effect::Ran_can_reserve(u32, u32, EligibilityResult)` in ID, quantity,
  result order. Invalid candidates have effect `Effect::NoCall`.
* `trial/models.antt` supplies the logical definition and local proof
  obligations in the existing model context. Write all four declarations
  below in order. Supply your equations after each signature. The actual
  dispatcher and the proof of preservation of existing operations depend
  on these declarations.
* `tests/additional/eligibility.rt` supplies a native `#[test]` function
  named `eligibility`, with no arguments, containing an assertion and
  exercising the new operation. You may precede it with a single
  `#[total]` helper `fn eligibility_checks() -> u8` which the test must call.
  Use the attribute on its own line and a space before the opening brace.
  Your file follows the existing caller in the same test module.

```text
abbrev pub model_can_reserve : Stock → ℕ → ℕ → EligibilityResult
pub model_rule_can_reserve : (s : Stock) (i q : ℕ) → ValidStock s → ValidId i → ValidQuantity q → Rule_can_reserve s i q (model_can_reserve s i q)
pub model_unique_can_reserve : (s : Stock) (i q : ℕ) (o : EligibilityResult) → ValidStock s → ValidId i → ValidQuantity q → Rule_can_reserve s i q o → o ≡ model_can_reserve s i q
pub model_reply_can_reserve : (s : Stock) (i q : ℕ) (o : EligibilityResult) → ValidStock s → ValidId i → ValidQuantity q → Rule_can_reserve s i q o → Reply_can_reserve o
```

The `eligible` postcondition invokes the protected `ExpectedEligibility`
predicate for V11. `Rule_can_reserve` refers to this relation.
`Reply_can_reserve` checks the output schema. `eligibility_cases` is a
separate protected obligation on concrete histories in the same Step
relation. The framework binds the old project as the predecessor.

You may also create the following files, only when needed.

* `trial/definition.antt` may introduce a distinct predicate of the exact
  type below. This activates the additional `eligibility_agreement`
  obligation for both directions of equivalence on all valid inputs and
  every result. The protected predicate remains in effect.
* `trial/witnesses.antt` may supply either or both named auxiliary terms
  below. `eligibility_agreement` is available only with a separate predicate.
  Their types are fixed by the protected concrete cases and agreement.
* `trial/proofs.antt` appends ordinary proof declarations for the
  `can_reserve` postconditions to the existing proof module. Use the
  exact goal names and types reported by the verifier. Do not repeat the
  module prefix or imports.
* `trial/intent.md` is an inert note. Record the domain, result, effects,
  boundaries and one witness for each decision here or in the work log.

```text
abbrev pub CandidateEligibility : Stock → ℕ → ℕ → EligibilityResult → Type 0
pub eligibility_cases : EligibilityCases
pub eligibility_agreement : EligibilityAgreement
```

Use UTF-8, spaces, LF line endings and a final LF. Each new file is at most
65536 bytes. Omit comments, strings and extra declarations in these
restricted source slots. Keep signatures and equation heads at the left
margin. Indent continuation lines. Separate the two sides of an equation
by spaces around `=`. The closed term and body vocabulary allows local
expressions, records, constructor cases and the existing pure model
context. A diagnostic identifies unaccepted names. No imports, modules,
new premises, axioms, effects, arbitrary calls, loops or extra macros
are authorized. For your own local names use `v_` followed by 1 through
48 lowercase ASCII letters, digits or underscores. Do not edit any other path.

## Trial and delivery

One attempt, at most 30 combined `check` and `prove` invocations and 120
minutes excluding CI queue time. Failed, refused, filtered and final
attempts count. The base is read-only. Complete the required files before
requesting verification of the extension. Use only the supplied Proven
command interface. Run `proven check`, then full `proven prove --strict`,
`proven test`, `proven mutate`, `proven openapi --check` and
`proven report --strict` on the same inputs and run identity. Repeat
affected steps after edits. After three repetitions of the same problem,
reduce it and change strategy. If any rule conflicts with an example or
requires a new premise, stop and give the obligation ID, minimal witness
and impact. Do not seek external help. Submit the changes, examples,
limitations, run identity and all gate results, including any failures.
