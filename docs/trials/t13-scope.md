# T13 inventory extension · operator review draft

**Pending approval and execution. Keep this file outside the measured session.**
The [owner's decision](../reviews/owner-decisions.md#expanded-operation-intent)
approves the operation intent in [intent-v1](../reviews/intent-v1.md) at
`5a6e00d2efa708ff7462b4469e13e8ed6258f393`. The [technical notes](../reviews/intent-technical.md#original-application-and-isolated-t13)
identify checks. Neither document authorizes a particular extension policy,
formula, executable, agent change or trial result.

[PRD §11.1](../../Proven-PRD.md#111-independent-agent-trial) governs the single
attempt. Preserve §§05–11, 15, 17 and appendices A and C, the
[B15 and B16 prerequisites for B17](../../Proven-Backlog.yaml), and the
[SDK](../POC-SDK-SCOPE.md), [agent](../POC-AGENT-SCOPE.md) and
[trust](../POC-TRUST-SCOPE.md) addenda. The following file paths, symbol
names and admission procedure are proposed operator choices. They require
review before the attempt. The [operator procedure](../../toolchain/trials/t13/README.md)
and [public assignment](t13-assignment.md) specify separate views.

## What must be frozen before start

1. **B, the passing base.** Retain a protected revision, successful B15
   decision and required external check, T01–T12 records, the native
   inventory publication and execution identity, complete source and
   dependency hashes, policy and reports. Freeze its `examples/inventory`
   tree with four routes and three OpenAPI operations. Retain the B16
   common instructions for Codex and Claude Code, portable skill, pinned
   Rattle and AnTT material, working example, glossary and troubleshooting.
2. **O, the isolated overlay.** Outside the candidate tree, freeze the
   complete per-file manifest, old and new graph, V11 formula and type,
   obligations, route and renderer mappings, independently authored OpenAPI
   reference and tests, project projection, pre-execution scanner,
   harness, public brief and template, access rules and time accounting.
   Bind O to B and the exact PRD, backlog, addenda and intent digests.
   Preserve the old policy and all old operations, witnesses, tests,
   assumptions, protected declarations and mutation expectations.
3. **Record separate decisions.** The domain owner reviews the intent,
   response table, state effects, input limits and examples against O.
   The verification reviewer checks the formula, quantifiers, proof
   dependencies, source maps, guards, bindings, predecessor, frozen
   expectations and effective edit scope against B and O. The operator
   must separately authorize the exact execution policy, isolation and
   admission checker. Retain reviewer identities, scopes, decisions, time,
   authenticated revisions and hashes outside the workspace. A local
   approval field has no authority. A change to a reviewed input voids
   the affected decisions.

The following SHA-256 values identify the independent draft inputs at
`8a846ae769eb74d946517cfc63d154903c78192b`. Verify them again at freeze.
The [contract observer](../../tests/contract/cases.py) extracts both
manifest strings from the PRD. It reads no submitted source.

| Input | SHA-256 |
|---|---|
| PRD | `1eaa0df7502a518ffb4726e3a725693d674fcbe4428fda6334a5b58352ca8fdd` |
| Backlog | `dda30fd5bfdc433f59ff17a74a92f97dd906424c82f220be570f5f895ef415e0` |
| Operation intent | `c0a42df46bfba8822a9643a3f6794acf6173bed4a673708204d936b312951561` |
| §07 manifest | `9c46d08b42bd824e798170304448b4979c00d844d288f90f99454785375b03cf` |
| §07 plus §11.1 manifest | `9f35a4c99d600adcf56b6af20468bb0ef273322726d28055835f9ec1d8599780` |
| Base OpenAPI reference | `0b53bf9808c2cb376309a250346088bd079fe083dc86d26bc50ad4550f1dcf29` |
| Extension OpenAPI reference | `1455725c3421f3f128391d740a784201ce82ddae550d642eb34d6b59ea476577` |

## Independent expected relation for review

Use the mathematical predicate `ExpectedEligibility(S,i,q,r)` of type
`Stock → ℕ → ℕ → EligibilityResult → Type 0`. It must be defined independently
of the submitted model, handler, proof and generated dispatcher. Quantify
over every invariant stock with both fields in 0…1,000,000, every valid
ID in 1…65,535 and every quantity in 1…1,000,000. These bounds include
valid unknowns, exhausted stock, equality and excess. Use natural arithmetic.

* For `i ∈ {1,2}` the only allowed result is `Eligible(y)` with `y.id = i`.
  Require `y.can_reserve = true ⇔ q ≤ S[i]` and
  `y.can_reserve = false ⇔ S[i] < q`. Both decisions return 200.
* For `i ∉ {1,2}` the only allowed result is §11.1's `UnknownProduct`.
  The proposed local constructor `EligibilityUnknownProduct` denotes
  exactly that decision and maps to 404 `unknown_product`. The existing
  reservation decision already uses the unqualified constructor name.
  Keep the manifest model and contract named `Eligibility`.
* Require no write and equality of **both** fields in the post-state for
  every outcome. The read's result carries no replacement state. Bind the
  protected predicate at `inventory::can_reserve` with `s,id,quantity,result`
  in that order. Bind unchanged state and no commit in the shared Step.
  Require a matching agent definition. Any distinct candidate predicate
  needs checked equivalence in both directions on the entire domain.
  The protected clause always invokes the independent predicate.
* Validate path and query before lookup. Invalid typed candidates give
  `Invalid`, no call and unchanged state. Test 422 including missing or
  repeated quantity and ID 3 with quantity zero. A valid unknown makes
  one call. Retain PRD framing, error precedence, method, path and number
  rules. HTTP statuses, headers and bytes remain tested behavior.

## Proposed admission boundary

The external controller owns `/work/operator/{base,policy,review,issued,logs}`.
The guest sees a fresh copy W at `/work/guest/inventory` and only the
approved public materials. On each command freeze W, compare its full
tree against B, then construct a new, disjoint, read-only snapshot S at
`/work/operator/issued/<digest>/project`. Keep grants and output separate from
both. Record every source byte range, origin, destination, inserted fixed
separator, hash and diagnostic offset in both directions. Rehash before
execution and publication. A changed input starts a new evidence identity.

| Permitted W delta | Admission and projection into S |
|---|---|
| `api.toml` | Exact B bytes, one LF and only the §11.1 block, including its final LF. Compare to the independently frozen complete manifest. |
| New `bodies/can_reserve.rt` | Copy the submitted handler body verbatim under that name. O fixes its signature, access, dispatch and postcondition. |
| New `trial/models.antt` | Append the agent's matching logical definition and required rule, uniqueness and reply proofs to `specs/Models.antt`. Freeze their types and required consumers. |
| Optional `trial/definition.antt` | Append the distinct predicate to `specs/Contract.antt` after the protected expected predicate. Always add the protected equivalence obligation when this file is supplied. |
| Optional `trial/witnesses.antt` | Append agent terms for O's independently frozen concrete case and equivalence obligations to `specs/Witnesses.antt`. Preserve the existing coverage and initialization. |
| Optional `trial/proofs.antt` | Append only permitted ordinary proof terms to `proofs/Lib.antt`. Require checked dependencies on the candidate definition, any equivalence, V11 and the new witness obligations. |
| New `tests/additional/eligibility.rt` | Append the submitted native tests to the consumed `tests/caller.rt`. O fixes their entry identity and requires actual execution. |
| Optional `trial/intent.md` | Keep as session evidence only. |

Preserve every old source file or exact old byte prefix in S. The only
re-encoded files are the four policy documents detailed below. W contains no
edits to old bodies, models, proofs, test files or policy. The agent
authors each addition, including the declaration, definition, body,
proof and tests. The projection may copy bytes and insert preapproved
fixed declarations or delimiters only. It may never synthesize, repair
or select submitted code. Keep the intent record and full W diff as
evidence. The projected S diff alone cannot establish authorship.

Before any script, compiler or verifier sees a candidate, compare names,
types, file kinds, modes, paths, additions, deletions, moves and dependencies
against the approved envelope. Exact byte equality suffices for fixed
parts. Variable sections need closed syntax and declaration checks that
exclude escaping the slot, shadowing, changing imports, new assumptions,
axioms, unchecked effects and build directives. Reject unsafe paths, links,
extra files and changes to the effective protected graph. Refuse ambiguous
input before execution and record the reason. No trial edit can confer
authority. Preserve the ordinary application write policy for all projects.

### Frozen operator additions

* O's `policy/catalogue.json` adds `Eligibility` as a read and
  `can_reserve` with V08, V10 and V11. `policy/bindings.json` adds that
  handler with the decision, success and error mapping above and the
  `eligible` clause with the independent [expected predicate](../../toolchain/trials/t13/Expected.antt).
  Additional mandatory postconditions bind [concrete histories](../../toolchain/trials/t13/Coverage.antt)
  and, if applicable, [equivalence](../../toolchain/trials/t13/Agreement.antt).
  These are checked as consequences outside the definition of Step, which
  keeps the history statements free of circular definitions. Set the unused
  third trace slot to `can_reserve`. Preserve every older semantic binding,
  assumption and the invariant. Relabel only the copied SDK test references
  as `standalone_*`, leaving the full mandatory external tests in place. Freeze the additional
  documentation and required native test in `policy/documentation.json`
  and `policy/unit.json`.
* The external bundle adds `reviews/inventory-t13.json`,
  `checks/inventory-t13.json`, `claims/inventory-t13.json` and
  `clauses/inventory-t13.txt`. Keep the logical project `inventory` for
  the parent and all children as required by the checker's `separate`
  predicate. Use separate review IDs `inventory-base` and `inventory-t13`.
  Bind `profile=extension`, the unchanged
  inventory crate, `baseline=examples/inventory-t13` for the separate
  reviewed projection, `parents=["examples/inventory-t13-prior"]` and
  `added=["can_reserve"]`. Freeze this single predecessor in
  `standalonePredecessor` before review. Copy B byte for byte except for
  the re-encoded `policy/bindings.json`, where only each operation's
  `tests` list changes to the corresponding SDK probe IDs. Require the
  entire old binding, including those lists, to match the extension.
  Preserve B verbatim at `examples/inventory` in the protected grant
  and archive the original PR records under `operator/t13-pr/`.
  The observer must verify both copies against the qualified B and
  reconstruct all historical test assignments and source bindings.
  Retain the original mutation requirements
  from `mutations/inventory.json` byte for byte as `mutations/inventory-t13.json`.
  Copy the frozen extension reference to
  `references/inventory-t13.json`. Use standalone probe IDs above 1000
  for the isolated schedule. Keep the full independent wire suite,
  including its T13 case, in the external release controller. That
  controller decides T13 from all records.
* The dedicated [adapter](../../toolchain/trials/t13/adapter.py) checks the
  original external preauthorization, enforces the closed slot grammar
  and invokes the installed `proven-prepare inspect` for static package
  validation outside W. The adapter issues the Plan itself and binds it
  to B, O, S, the predecessor and the trial. A direct SDK review would
  require knowing the candidate's protected source digests before the
  measurement. No such decision is inferred. No authority environment,
  writable private evidence or approval source enters the guest.
  The operator restricts an unchanged base to read-only commands. No
  generic development scope or broadly writable profile is authorized.

## Measured session

Warm the approved toolchain on isolated Linux x86-64-v3 with AVX2.
Use loopback, fresh application actions, no untrusted cache and A04
restrictions. Start one agent in a fresh conversation with no inherited
transcript, prior experiments, evaluator files, other sessions, hidden
tests, or proposed implementation or proof. Give it only the approved
description and template, public instructions, allowed scope and passing
base. Record model, version, settings, harness and hashes of all accessible
materials. No additional model, human help, coordinator repair or retry.

Start the monotonic clock when the task and workspace become available.
Stop at submission or the limit. Enforce at most **30 combined check/prove
iterations and 120 minutes**, subtracting only independently timestamped
CI queue intervals. Count each attempted check or prove, including failed,
filtered, refused and final invocations. Route all calls through the same
meter. Disable unmetered alternatives. Record start, end, each command,
queue receipts, diagnostics, output, status, diff and counters, including
failures and interruptions. Preserve the §11 three-repetition rule and
conflict stop with ID, minimal witness and impact. An environment failure,
missing evidence or overrun cannot succeed. No post-start review may
repair the attempt.

## Acceptance and clean replay

* Check the exact projected snapshot through `proven check`,
  `prove --strict`, `test`, `mutate`, `openapi --check` and
  `report --strict` with a common identity for that snapshot. Require
  authenticated full-program actions, complete V01–V11, U01–U04 including
  the frozen predecessor, shared Step and finite history, independent
  source and binding audit, actual publication, test execution and all
  applicable AIV and SI controls. Verify the old handlers, declarations,
  specifications and proof dependencies against B. Account for new matches,
  method availability and changed technical schema bytes.
* Run [T02 and T06](../../tests/contract/README.md) with the extension
  profile. Compare the entire generated tree including historical inputs.
  Require exactly five routes and four public operations. Compare the
  [independent reference](../../tests/contract/reference/extension.openapi.json),
  generated file, CLI and HTTP bytes with the offline validator and
  consistency checks. Recheck all affected base obligations and controls.
* Run [the complete wire suite](../../tests/wire/README.md) with
  `--extension`, run ID, actual production, instrumented and pressure ELF
  paths and digests, OpenAPI file and empty log directory. Preserve the
  original [vectors](../../tests/wire/corpus.py) and [boundary session](../../tests/wire/t13.py)
  on production and under T08. Read both items initially and after each
  probe. Include quantities just below, equal to and above each initial
  stock, exact debit of each, quantity one at zero, valid unknowns,
  malformed and repeated query, and invalid-before-unknown. Retain all
  raw exchanges, call counts and state observations.
* Preserve Appendix C reports, assumptions, run links, hashes, proof and
  mutation classifications, diagnostics, tested ELF identity, timestamps,
  full session evidence and the authenticated base and extension diffs.
  B18/T14 uses the documented setup in a second clean checkout. Reapply
  the recorded agent bytes and frozen overlay without another model call.
  Reproduce both profiles with separate linked identities, compare the
  required deterministic artifacts and decisions, and record executable
  digests and explanations for any permitted differences.

The G7 voting application and G8 benchmark have their own fresh sessions,
briefs, isolation and evaluation. Their results cannot substitute for T13.
This draft confers no trial, review or release credit.
