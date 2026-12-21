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

The following relation is part of the protected contract. It is
already supplied by the framework. Do not copy it into the write slots.
The capitalized names are logical constructors. Fields a and b are the
two stocks.

```text
abbrev pub ExpectedEligibility : Stock → ℕ → ℕ → EligibilityResult → Type 0
ExpectedEligibility s i q (Eligible y) =
    (y.id ≡ i)
  × (((i ≡ 1) × (((q ≤ s.a) × (y.can_reserve ≡ true)) ⊎ ((s.a < q) × (y.can_reserve ≡ false))))
    ⊎ ((i ≡ 2) × (((q ≤ s.b) × (y.can_reserve ≡ true)) ⊎ ((s.b < q) × (y.can_reserve ≡ false)))))
ExpectedEligibility s i q EligibilityUnknownProduct = (i ≢ 1) × (i ≢ 2)
```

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

The following protected propositions are supplied. The first is required
in every submission. The agreement obligation is conditional on a separate
predicate. These are statements of the obligations. Do not copy the
declarations into your files.

```text
abbrev pub EligibilityObservation : Stock → ℕ → ℕ → EligibilityResult → Command × Transition
EligibilityObservation s i q r =
  (Call_can_reserve record { closed = true; path_id = Number i; query_quantity = Number q },
   record { after = s; commit = false; effect = Ran_can_reserve i q r })

abbrev pub EligibilityAnswer : ℕ → Bool → EligibilityResult
EligibilityAnswer i b = Eligible record { can_reserve = b; id = i }

abbrev pub EligibilityCases : Type 0
EligibilityCases =
    ValidStock Seed
  × Run Seed (EligibilityObservation Seed 1 9 (EligibilityAnswer 1 true) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 1 10 (EligibilityAnswer 1 true) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 1 11 (EligibilityAnswer 1 false) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 2 3 (EligibilityAnswer 2 true) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 2 4 (EligibilityAnswer 2 true) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 2 5 (EligibilityAnswer 2 false) ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 3 1 EligibilityUnknownProduct ∷ []) Seed
  × Run Seed (EligibilityObservation Seed 65535 1000000 EligibilityUnknownProduct ∷ []) Seed
  × Run Seed (offer 1 10 (purchase 1 10 0) (stock_of 0 4) true ∷
      EligibilityObservation (stock_of 0 4) 1 1 (EligibilityAnswer 1 false) ∷ []) (stock_of 0 4)
  × Run Seed (offer 2 4 (purchase 2 4 0) (stock_of 10 0) true ∷
      EligibilityObservation (stock_of 10 0) 2 1 (EligibilityAnswer 2 false) ∷ []) (stock_of 10 0)
  × Run Seed ((Call_can_reserve record { closed = true; path_id = Number 3; query_quantity = Number 0 },
      record { after = Seed; commit = false; effect = NoCall }) ∷ []) Seed
  × Run Seed ((Call_can_reserve record { closed = true; path_id = Number 1; query_quantity = Missing },
      record { after = Seed; commit = false; effect = NoCall }) ∷ []) Seed

abbrev pub EligibilityAgreement : Type 0
EligibilityAgreement =
  (s : Stock) (i q : ℕ) (r : EligibilityResult)
  → ValidStock s → ValidId i → ValidQuantity q
  → (CandidateEligibility s i q r → ExpectedEligibility s i q r)
    × (ExpectedEligibility s i q r → CandidateEligibility s i q r)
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

### Accepted spelling in the write slots

Use plain decimal literals without type suffixes. The Rattle fragments
admit blocks, fields, records, constructor paths, `if`, `else`, `match`,
`return`, `let`, comparisons and boolean operators. No mutable bindings,
method calls or type annotations are available inside these blocks.
Qualified constructors use `::`. In the test, use `assert!` directly in
the registered function. The available application calls in a test are
`initial`, `dispatch`, `reserve`, `get_inventory`, `can_reserve` and the
optional `eligibility_checks` helper. Use the supplied signatures and
constructors as declared. The test file begins with the first attribute
without a blank line. Use a single space before the first block delimiter.

Enter the two-line headers literally. The first is optional and must
precede the second if present. In each case follow the last character
shown with one space and the opening brace.

```text
#[total]
fn eligibility_checks() -> u8
```

```text
#[test]
fn eligibility()
```

The test must contain its own `assert!`. If the helper is present the
test must call it and the helper cannot call itself. At least one of
these functions must call `dispatch` or `can_reserve`. Other existing test
helpers are outside the allowed vocabulary. Repeated query fields and
other conditions that cannot be represented directly in the typed layer
are exercised separately over the wire by the independent tester.

Use matching delimiters, with at most 64 levels of nesting. The following
is the Rattle vocabulary in both files, in addition to decimal numbers,
`_` in patterns and local names of the form `v_` described above. Only
local names can follow `let`. The middle group lists other local names.

```text
if else true false match return let Eligibility EligibilityResult Eligible
EligibilityUnknownProduct id quantity can_reserve s a b

x y v z ok low high equal known enough first second other less more unknown
seed read stock item available answer allowed can same empty out
debit post qty q i count bad missing value data state next before after
invalid request response entry item_id units decision valid

:: => == != <= >= && || ( ) { } . , ; : = < > !
```

The test file additionally permits these identifiers.

```text
assert initial dispatch reserve get_inventory eligibility_checks
Request Stock Field Number Missing InvalidField Command Call_can_reserve
Candidate_can_reserve closed path_id query_quantity commit after effect
Effect Ran_can_reserve NoCall Reservation Reserved decision next reserved
available Lookup Found Item UnknownProduct MissingProduct InsufficientStock
```

Only these qualified names are accepted within their respective scopes.

```text
EligibilityResult::Eligible EligibilityResult::EligibilityUnknownProduct
Effect::Ran_can_reserve Effect::NoCall Command::Call_can_reserve
Field::Number Field::Missing Field::InvalidField
Lookup::Found Lookup::MissingProduct
Reservation::Reserved Reservation::InsufficientStock Reservation::UnknownProduct
```

Inside the handler only `Eligible` can be called. Test code may also call
the functions listed above and the constructors `Number`, `Call_can_reserve`,
`Ran_can_reserve`, `Reserved` and `Found`. Indirect calls are prohibited.
The syntax guard treats an identifier followed by a parenthesis as
a call except for `if`, `return` and `match`.

In logical equations, use spaces around `=`. Parentheses, brackets, records
with `id` and `can_reserve`, local `let` bindings, pairs, projections,
comparisons and logical connectives are permitted. Arbitrary helper names
outside the local naming convention are rejected. The following terms
are in the approved vocabulary, subject to normal scope and typing.

```text
record let in elim true false eqb leb cond Eligible EligibilityUnknownProduct
id can_reserve a b tt refl grind_qf auto sym subst inl inr Unit Bool specs needs
ExpectedEligibility EligibilityCases EligibilityAgreement
```

The logical vocabulary also admits the declared names of your models,
optional predicate and witnesses, `v_` locals and the following names
and punctuation. A bare underscore is unavailable as a wildcard.
For a local `let` binding choose a `v_` name. Braces may only delimit
`record` fields. The logical equations permit no additional type
annotations. Use the same nesting limit as in the Rattle slots.

```text
s i q v x y o r t u p e h d z answer stock item units yes no
known valid bounds valid_id valid_q valid_quantity safe supplied admit_id
ready admitted rule proof match_request available quantity result same left right
( ) { } [ ] . ; = , ? | → ↦ λ × ≡ ≢ ≤ < ⊎ ⊥ ∙
```

For an additional proof in `trial/proofs.antt`, use the exact name from
the compiler. A signature has the form `pub NAME {𝓁} : needs.NAME-goal {𝓁}`.
Only new handler clauses belong in this file. Keep every signature and
its equations together. Do not add a module or import.

## Trial and delivery

The supplied project is `/work/inventory`. Read `/work/AGENTS.md` and
the public instructions it links. The current directory starts at
`/work`. Make all application edits in the supplied project. Do not
commit, use subagents, access external services or alter the installed
instructions. Submit by leaving the files in place and giving the final
answer. The controller captures the full diff and command results.

For this trial, keep the supplied Inventory manifest at `format = 1`.
Follow this assignment's command sequence and run-ID instructions where
the general SDK examples differ. Only command arguments reach the worker.
Exported shell variables stay local.

Run the `proven` commands on PATH inside the project directory. They use
the current visible snapshot on a separate isolated Linux worker. Allow
long verifications to finish. Use `--json` for structured output. For
`test`, `mutate` and `report`, pass `--run-id` and the actual ID
returned by the full strict proof as two separate arguments.
Both `check` and `openapi --check`
produce separate command IDs. Keep all receipts.
When available, observation files are under `/work/observation-N`. They
are outside the submission. Do not write to them. Never access the
transport or operator files.

One attempt, at most 30 combined `check` and `prove` invocations and 120
minutes excluding CI queue time. Failed, refused, filtered and final
attempts count. The base is read-only. Complete the required files before
requesting verification of the extension. Use only the supplied Proven
command interface. A trial permits at most 400 mediated requests.
The unchanged base allows only `describe`, `contracts`, `goals`,
`read-report` and `explain`. An admitted extension adds the six commands
below. Calls to `dev` and `build` are refused and consume an iteration.

Run `proven check`, then full `proven prove --strict`,
`proven test`, `proven mutate`, `proven openapi --check` and
`proven report --strict` on the same inputs. Share the strict proof run ID across
test, mutation and reporting. Repeat
affected steps after edits. After three repetitions of the same problem,
reduce it and change strategy. If any rule conflicts with an example or
requires a new premise, stop and give the obligation ID, minimal witness
and impact. Do not seek external help. Submit the changes, examples,
limitations, run identity and all gate results, including any failures.
