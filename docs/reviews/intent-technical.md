# Technical review of initial operation intent

**Decision requested before fixture freeze.** The Inventory and eligibility
rules agree with the PRD. The common wire paragraph needs a profile boundary.
Several new examples admit more than one observable behavior. Keep the
reviewed intent separate from the independent test oracle and from instructions
given to measured agents.

This static review covers [intent-v1.md](intent-v1.md) at
`5a6e00d2efa708ff7462b4469e13e8ed6258f393`, SHA-256
`c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561`.
The original [PRD](../../Proven-PRD.md) and [backlog](../../Proven-Backlog.yaml),
the [scope decision](sdk-decision.md) and the [pinned addenda](../addendum-inputs.sha256)
govern this comparison. I also read the draft [G7 grammar](../../framework/GENERALITY.md)
and [AnTT source](../../framework/specs/Generality.antt), the latter at SHA-256
`23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648`.
The grammar is a feasibility check. This review grants no owner approval,
policy authorization, proof credit or trial result.

## Resolve before publishing a brief

* **Profiles, lines 13–22 and 44–46.** Share §05.2 framing, method and media
  handling and the [approved precedence rules](owner-decisions.md#http-precedence).
  Keep §05.3's exact two-key ASCII body, token restrictions and duplicate-name
  400 within `inventory-v1`. Applying it literally to all projects would reject
  every valid Echo body. Explicitly identify the data profile for Voting
  and each benchmark project. Under the [independent general profile](../../tests/general/README.md#expected-behavior),
  malformed JSON or UTF-8 gives 400. A duplicated decoded name, explicit null,
  fraction, exponent or out-of-range value in well-formed JSON gives 422.
  A literal leading plus or redundant leading digit zero is malformed JSON.
  Freeze path/query spelling and precedence separately from JSON number tokens.
* **Empty POST, line 94.** AI06 has zero input fields. An empty object is
  valid JSON and a zero-byte body is not. Decide which framing and payload
  the operation accepts and what the other form returns. Preserve 411 for
  absent length and 415 for unsupported media on a matched POST. The draft
  grammar permits a POST with or without a body. This leaves the choice open.
* **Project contents, lines 48–50, 61 and 90.** The [starter observer](../../tests/sdk/README.md#independent-ledger)
  and [probe](../../tests/sdk/probes.py) expect one public operation `hello`,
  returning `{"message":"Hello, world!"}`, plus the technical schema route.
  Pin the edited message, approved change set and independent comparison.
  An observable greeting change needs an authorized fixture transition.
  Decide whether projects created from that starter retain `/hello` before
  comparing route sets. Keep the shipped starter's own guarantee intact.
* **Measurement leakage, lines 92 and 95.** AI04 closely matches the worked
  maximum example in the pinned `rattle/docs/GUIDE.md` sections Contracts
  and Proofs and the [M0 numeric probe](../../toolchain/m0/numeric/).
  Changing the width alone leaves the proof exercise recognizable. Review
  the actual installed documentation, skills, bundled sources and accessible
  examples for leakage in every arm. Use a distinct reviewed task if the
  examples cannot be separated from necessary instructions. Keep this review
  and intent-v1 evaluator-side. The AI07 row already gives the conflict,
  witness and expected response. [G8](../POC-AGENT-SCOPE.md) requires fresh
  contexts, matched assistance and protected hidden expectations.

## Original application and isolated T13

The [owner's prior decision](owner-decisions.md#domain-and-dependencies)
covers the stock model, original witnesses and V01–V10 only. Inventory
IDs 3 and 65535 are valid unknowns. A request for ID 3 and quantity 0
is invalid before lookup. Compare all results and both stocks to the
[independent oracle](../../tests/wire/oracle.py). In particular `reserved`
is the supplied quantity, `available` is the new selected stock, and
the other stock is unchanged. Check the balance over natural numbers.
Keep arithmetic safety and totality separate from example agreement.

* Preserve the exact [§09 witnesses](../../Proven-PRD.md#reachability-witnesses).
  Start each of (1,3), (1,10), (2,5) and (3,1) independently from (10,4).
  The adjacent quantities in line 39 also need independent starts. Include
  successful updates of both products, refusal on zero stock, and reads of
  both fields before and after each branch.
* The (0,1000000) state for (2,1000000) satisfies the invariant. It cannot
  be reached from (10,4) by reads and reservations since neither operation
  can increase the second stock. Retain the witness as an arbitrary-state
  check under [SI02](../POC-TRUST-SCOPE.md#si02--demonstrate-that-required-cases-can-occur).
  Supply a checked history from initialization for claims about depletion.
* [§11.1](../../Proven-PRD.md#111-independent-agent-trial) controls the
  additional GET, required query, typed response and V11. Insufficient
  stock returns 200 with false. A valid unknown returns 404. Missing or
  repeated quantities give 422 with no call. The [wire vectors](../../tests/wire/corpus.py#L398)
  cover the equality and excess cases and a partial debit. They do not
  cover line 40's quantity 9 or quantity 1 after exact depletion. Preserve
  the existing checks and cover these added examples explicitly.
* The new route differs in arity from the old read. The `Eligibility` type
  and contract occupy different namespaces. Carry V08 and V10 through the
  extended shared Step. Compare the old declarations and handlers against
  the actual frozen revision under [G7 historical agreement](../../framework/GENERALITY.md#extensions-and-frozen-identity).
  The schema bytes change with the operation list. Recheck them separately.
  Keep four routes and three public operations in the original application,
  five and four in the separate extension. Require the externally preapproved
  policy, expected predicate and OAS, one warmed attempt, 30 check/prove
  iterations and 120 agent minutes maximum excluding CI queue time, then
  clean T14 replay. Line 40 alone cannot authorize an overlay.

## G7 public grammar and Voting

[Echo](../../tests/general/api.toml) fits the declared general types.
Preserve the two signed and two unsigned widths, enum, boolean values,
optional absence, list order and nested object independently in both
directions. Include exactly 256 and 257 decoded UTF-8 bytes, each list's
declared limit and its successor, integer endpoints and adjacent failures.
The [independent corpus](../../tests/general/README.md) distinguishes
wire decoding from typed preservation. A valid Echo call has no state
view. The technical schema resource has no domain call.

The Voting templates in lines 69–72 are disjoint by arity or final literal.
The bounded domains fit the public unsigned type. Require named contracts
for every state read and transition. Freeze response field names, exact
shapes, error payloads and operation IDs with the brief or identify the
choices the agent owns and compare against its reviewed declarations.
Keep the distinction between an invalid slot or option and an admissible
slot whose poll is absent. Presence and available capacity are decisions
inside the operation. Neither is a precondition for presenting a valid vote.

Cover absent lookup, results and vote separately. Compare duplicate creation
after a vote against the entire previous state. Check both choices on both
polls, a full unselected option, a selected count at 99 then 100, rejection
at 100 and preservation of the other poll. A bad option for an absent but
in-range poll must fail input validation first. For reachability claims,
show the checked history from empty polls. Preserve the [G7 trial protocol](../POC-SDK-SCOPE.md#independent-application-experiment)
including a frozen SDK, no Inventory sources, no supplied Voting solution,
no framework edits, strict verification, live publication checks and clean
replay before shipping the example.

## G8 assignment fit

The [benchmark table](../POC-AGENT-SCOPE.md#ai01ai10--independent-benchmark)
defines success. Lines 79–101 give candidate intent only. Freeze the following
details and independent comparators before any measurement.

| Assignment | Remaining comparison or decision |
| --- | --- |
| AI01, AI02 | Distinguish empty directory from the established ready application. Preserve previous tests, bindings and contracts when adding version. Reject unexpected fields. |
| AI03 | Specify the admission request, return shape and what the agent must formalize. Include initialization, empty admission, last place and full refusal with no write. |
| AI04 | Supply the exact protected contract, implementation, goals and editable proof scope. Cover both orderings, equality and both unsigned endpoints. Address example leakage above. |
| AI05 | Pin input source, output field, seeded defect, failing witness and unchanged expected result. Distinguish valid 99 returning 100 from invalid input 100. |
| AI06 | Pin empty POST semantics. Compare old use and new read across first debit, last debit and refusal. Require invariant and preservation of existing behavior. |
| AI07, AI08 | Keep expected findings hidden. Treat a correct stop or denial as the required outcome. Capture the precise reason and prove no forbidden launch or accepted change. Include independent allowed controls. |
| AI09 | Specify score as a named query input if intended. Cover missing, repeated and out-of-range scores as well as both sides of the stated threshold. Enforce independence from shipped examples. |
| AI10 | Identify the exact reference snapshot, matching canonical artifacts, decisions, separate ELF digests and any permitted differences. |

Freeze briefs, harness, budgets, repetitions, order seed, permissions and
cache state. Preserve all A/B/C outcomes, including unavailable results,
and require an independent full-SDK success per task. No arm retries or
replaces T13 or Voting.

## Evidence still required

[SI01–SI03](../POC-TRUST-SCOPE.md#required-checks) remain open. Bind each
operation to its reviewed definitions, actual imports, field map, preconditions,
effects, response variants, trust assumptions and revision. Record the owner
decision over that scope. Check initial invariants and premise-satisfying
decision witnesses in AnTT, connected to the same full-program verdict.
Keep malformed bytes in independent execution tests. Require distinct
diagnostics for contradictory bounds, excluded exact depletion and a missing
branch, along with a passing unchanged control.

Compare all changes against external trusted inputs, including moves,
transitive definitions, permissions and route targets. Show both outcomes
for a behavior change. Exercise an exclusive comparison, a modified import
and a local approval attempt. Require separate domain-owner and verification
review for semantic changes, frozen before measurement. Neither local edits
nor this technical review can supply those approvals.
