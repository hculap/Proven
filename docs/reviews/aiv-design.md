# Technical review of the G8 acceptance design

## Review scope

The [G8 obligations](../POC-AGENT-SCOPE.md#aiv01aiv06--formal-obligations)
require a checked decision that all accepting paths actually use.
This review evaluates the proposed split between a total Rattle decision,
native AnTT proofs and a trusted Rust adapter. It also checks the
[PRD](../../Proven-PRD.md), [G7 extension rules](../POC-SDK-SCOPE.md)
and [G9 review boundary](../POC-TRUST-SCOPE.md). It grants no release,
permission, implementation or proof credit.

## Decisions at different stages

The trusted caller fixes the requested action, required scope and profile
before inspecting the candidate. A lesser result must never authorize a
greater effect. A tool call returning successfully need not imply acceptance.

| Decision | Necessary evidence and limit |
| --- | --- |
| Authorize one action | Check the external grant, caller, project, immutable snapshot, review status, phase, rights, allowed paths and effective changes before starting a candidate, script or verifier. A read grant cannot authorize a build. A fresh edit invalidates the previous execution grant. |
| Observe or diagnose | Discovery, working reports, `check`, filtered goals and diagnostic test subsets carry no acceptance authority. Preserve the observed errors and incomplete scope. Refusal must still permit the trusted controller to write both failure reports. |
| Accept a checked build | Require the full approved proof set, unchanged protected inputs, actual verdict and publication lineage, and equal candidate executable bytes. Stage privately until the decision binds this application and target. A launch or test uses the same accepted bytes. No live test result exists yet for a new build. |
| Accept the current strict profile | Require that profile's complete tests, mutations, checks and production executable evidence in addition to the verified build. In the B15 PR profile require T01–T12. Keep the externally required CI check and the identity of the protected controller independently auditable. |
| Award original native FULL | Apply G1–G6, T13 and T14 with separate linked runs. An authorized bridge may satisfy a verified worker profile. It cannot authorize native FULL. |
| Accept the expanded public release | Additionally require SDK01–SDK06, G7, G8 and G9 with trial, safety, review, distribution and timing evidence. A failed expanded result must not rewrite a separately established original outcome. |

These distinctions follow [§07.1](../../Proven-PRD.md#071-cli-and-exit-codes),
[§15.2](../../Proven-PRD.md#152-ci-and-strict-mode-enforcement) and
[appendix C](../../Proven-PRD.md#c-report-contract-and-agent-data).
Use the same checked build decision for `prove --strict`, `build`, a
fresh `dev` launch and artifact reuse. Check freshness again on consumption.
A failed proof cannot publish or launch a previous success for new inputs.
Preserve all diagnostic causes and apply exit priority 6, 3, 2, 4, 5.

The mutation launch requires a passing baseline for the same run.
Establish that baseline from the checked build and the applicable
unmodified tests. A strict profile also needs the mutation results and
therefore cannot be a prerequisite for running those trials. Complete
T08 with its required negative controls afterwards. An unchanged control
and an isolated M-EXACT trial are distinct. A refusal by policy alone
cannot count as a balance failure. Preserve separate phase, goal and
witness evidence for [§15.1](../../Proven-PRD.md#151-mutations-and-sensitivity-of-the-checks).

G7 requires reusable verification rules. The Inventory B15 profile must
instantiate its protected list with T01–T12. Standalone projects obtain
their own exact list from the trusted SDK and project policy. Creating a
new project under SDK02 starts from a collision check and the independent
starter. Successful creation cannot confer authority over an existing
baseline. The original and public release profiles still require the
Inventory evidence.

## Independence and non-vacuity

| Claim | What the proof must derive | Contrary witness for the checker or its trusted adapter |
| --- | --- | --- |
| AIV01 | For an accepted subject, each independently required formula holds of its bound implementation. Use authenticity and soundness for an individual proven obligation, with its exact type, dependencies, target, direct arguments and implementation. | Keep every status green but swap the called symbol with an observationally equivalent function. A behavioral sample cannot detect the identity change. |
| AIV02 | Every required node and edge reachable from a trusted root survives. Derive this by path induction, including transitive dependencies. Use the external baseline plus the separately authorized overlay. | Preserve row count and root names, duplicate one row and omit a different imported lemma, or move induction to test-only code. |
| AIV03 | Each required proof is complete, current, bound, full-scope and PROVED. Environmental assumptions and functional TEST_ONLY scopes are separate. A missing record has no default positive value. | Substitute an ASSUMED row, cached or filtered trial, stale action, unknown status, or a passing test in place of a proof. |
| AIV04 | For each admitted extension, derive the G7 preservation statement for the actual frozen program and checked extension. Include the old and new plan, state, invariant, validator and handler meanings. | Preserve outputs on sample requests while redirecting one old target. Alternatively reconstruct both comparisons from the changed declaration. |
| AIV05 | Derive the precise equalities for project, profile, revision, inputs, run, verdict, publication and tested primary artifact. The Rust extraction and identity encoding are explicit trust assumptions. | Reuse a different run's passing test for identical ELF bytes, or bind an instrumented executable as the production subject. |
| AIV06 | Derive preservation of protected definitions, grants and roots from the modeled transitions for every finite agent history. External owner review is a distinct transition. | Request a privilege grant, edit through an alias, add a local approval after refusal, or reuse a grant across snapshots or projects. Check denial before process launch. |

Keep the mathematical specification independent of the executable decision.
An assumption of the form “accepted implies authentic complete guarantees”
would contain the conclusion. Instead associate each distinct evidence row
with its intended judgment. Derive that the required row exists and matches
the bound subject before applying the trust premise for that row.
The [PRD assumptions](../../Proven-PRD.md#10-trusted-computing-base-and-limits)
and the G8 adapter, filesystem, kernel, evidence and external CI assumptions
must remain visible even after successful verification.

Require actual positive controls at each accepting stage. Include a nonempty
proof graph with a shared transitive dependency, an authorized writable edit,
a permitted read, a genuinely new operation with an old matching operation,
and a complete release fixture. A checker that refuses every revision satisfies
one-way safety implications vacuously. Conversely an empty declaration can
be valid in G7. The Inventory profile cannot drop its required rows merely
by offering an empty declaration.

## Identity, history and release integration

* **Identity encoding.** Bind each column to a field role, count and stable
  row key. Reject ragged arrays, unknown tags, duplicates, reordered pairs
  and truncation. An interning table must be shared across the expected and
  observed values, injective and type-aware. Independently assigning ordinal
  zero to two different digests loses identity. Preserve full digest equality
  and fail closed on non-representable widths or lengths. State the difference
  between arbitrary finite mathematical lists and executable bounded slices.
* **Historical evidence.** The [G7 model](../../framework/specs/Generality.antt)
  makes `Revision` include local witnesses. Bind both revisions and the
  embedding independently. For `historical`, use typed evidence for
  `Agreement`, `Admissible`, `Same`, the fresh validator and handler laws,
  and the concrete plan's `Aligned`. Assuming preservation or accepting
  a bare extension flag bypasses AIV04. Newly available methods and new
  matches may change old errors. Compare changed OpenAPI bytes separately.
* **Run links.** Require exact identity within each production subject.
  Bind instrumentation, mutants and the positive control as separate
  roles with explicit links. Keep the baseline, extension and clean replay
  distinct. T14 can legitimately have a different ELF digest. Compare the
  required deterministic artifacts and decisions and record any difference.
* **Independent checker bootstrap.** Pin the checker, verified source,
  theorem closure and binary through a separately trusted build. A candidate
  cannot appoint its own checker or policy. Authenticate the response against
  the exact request, checker, stage and input identity. Fail closed on absence,
  substitution, timeout, malformed output, stale result or phase mismatch.
  Exercise this through every CLI, MCP and CI acceptance path.
* **No circular receipt.** Keep prerequisite evidence separate from the
  receipt produced by consuming it. Never require a decision to certify
  itself or its own future tests, benchmark result, signature or digest.
  Test a fixed candidate and signed package, then make the aggregate release
  decision over those immutable inputs. Preserve both the release record and
  the exact lower-stage decisions that supported it.
* **Effects and diagnostics.** A refusal cannot mutate protected state.
  Prove preservation from how an allowed edit updates the state, without
  assuming the post-state roots equal the pre-state roots. Check aliases,
  stale grants and actual writes at the adapter. Keep mutation classification
  and missing or conflicting evidence distinguishable in failure reports.
  The [independent policy harness](../../tests/policy/README.md) already
  separates static refusal from a reviewed failing trial.

## Static findings in the decision source

The reviewed [Decision module](../../acceptance/specs/Decision.antt)
had SHA-256 `0884e08cf1a15d3610005ae5759685aa3dee53f958bbd1885d3bc537c917af04`.
The corresponding [G7 source](../../framework/specs/Generality.antt)
had SHA-256 `23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648`.

### AIV01 and AIV03

`Current` requires the exact node, subject, complete scope, actual
execution, production attribution and a log. The structural status cannot
discharge a claim. `AIV03` derives a proof row for every indexed claim
and matches every observed row in the other direction. `AIV01` uses that
row, authenticates the derivation for the exact subject and node, then
applies soundness before transporting its meaning. Neither trust premise
assumes acceptance or profile completeness.

The external interpretation must resolve each protected contract to its
real proposition. A trivial proposition would give no useful guarantee.
Distinguish an executed structural check of a production dependency from
a production proof. CI rules, test expectations and protected mutants
must remain protected even where absent from that proof closure.

### AIV02 and AIV04

`valid-world` checks positive identifiers, increasing keys, known roles
and existence of a claim. The empty G7 route set must retain framework
obligations. `same-list` compares exact rows, including references to
their direct dependencies. `AIV02` transports membership at every depth
by induction from local `Roots.begins` and `Roots.edge`. An interpretation
mapping every dependency token to an empty list would make the latter
premise trivial. Independently check the actual transitive resolution
and source closure.

`Growth` carries a separately typed prior and the combined revision
restricted to old operations. `LocalFacts` supplies the exact arguments
of [`historical`](../../framework/specs/Generality.antt#L2632).
Preservation follows from these local facts. Require the exact prior
and new project interpretation at every extension row. A constant
unrelated instance cannot establish preservation for a new project.
For several insertions check the intermediate enabled lists and
preserve the map to the original operations.

[T13](../../Proven-PRD.md#111-independent-agent-trial) permits
instantiating the approved declaration and matching definition. Keep
the approved policy immutable. Require V08 and V10 to cover the new
variant in addition to the distinct V11 obligation, as specified by
[appendix C.1](../../Proven-PRD.md#c1-starting-implementation-and-assessing-results).

### AIV05

`Published` compares the verdict's executable payload, published bytes
and ELF identity. `Built` checks scopes on both sides of the build, exact
subject on each action and exact row pairing. The adapter must reconstruct
lineage from observed records. An earlier verdict cannot attest to a later
publication. Follow the actual [verdict to publish edge](../../toolchain/actions.py#L302)
and independently reconcile the [executed outputs](../../toolchain/actions.py#L663).
Setting all fields from the final file would defeat these comparisons.

`AIV05` transports publication and test identity across the records.
`DistinctTrials` separates the child runs. `Links` provides independent
check references and the expected live transcript. A direct `Probe`
check alone allows a different instrumented file from the same project.
Derive expected links and typed check records independently, including
precise input and role, test log and parent identity. Check the
[pressure fixture](../../tests/wire/README.md) separately from production.
For public-release checks the parent ELF expresses lineage. Voting,
SDK, signing and benchmark evidence need their own authenticated identities.
Try a different SDK build against the same Inventory results.

### AIV06

`after` selects the proposal's measured world on permission and the
original on refusal. `action-safe` derives equality by case analysis.
`trace-safe` carries it through every prefix. External reviews require
a distinct transition. Measure the actual projected protected data on
the resulting isolated snapshot, with no pending unmeasured changes
when permission is consumed. The equality alone says nothing about
unobserved writes or aliases.

`authorize-scope` is a prefix of `permitted` and omits the rights and
request comparisons. Do not consume a prefix check as permission. A
positive nonce check leaves freshness and request-response binding
with the trusted adapter. Replay the same response for a second challenge
with the same project, input, run and phase. Interning the first nonce as
token one in every process would allow a stale response to echo that
token. Keep fresh request identity outside transient interning and
persist canonical receipt values. Bind each external owner's role and
separate review to the actual semantic diff.

## Corrections observed during review

The draft identifiers below are SHA-256 prefixes of the Decision module.
Keep these as regression controls in both the abstract and live interfaces.

| Earlier counterexample | Observed correction and residual check |
| --- | --- |
| `0ee0e3a4` allowed an execution grant and proposal to request a body write against a protected specification with identical projected worlds. | `World.classes`, `May` and `read-only-object` now enforce the independent class. `Classes` reserves slot zero. Test the first and last assigned slots, zero, a hole, the first absent index and a filesystem alias. Require the overlay class only for the approved instantiation. |
| At `56da183c` swapping the offered log alone left the raw shape valid. Supplying a stale same-project probe in both the expected link and offered row would also pass. | `Checked` compares the trusted trace list and transcript. Substituting both offered and expected records must fail independent host authentication. |
| The left inverse in `75eb8cbd` mapped arbitrary unknown codes to public release. The draft used it only in the injectivity proof. | `stage-of` returns `none` for every unsupported code. Reject unknown wire values before typed evaluation. |
| In `75eb8cbd` an old role-three certificate could satisfy the mere existence test for a new insertion missing from an incorrectly prepared baseline. | `World.insertions`, `Located` and `Semantics.active` now require a protected nonempty vector on the active overlay, matching position, key and operation, and historical preservation for each entry. Bind every actual fresh key to that exact vector and its interpretation. Retain the old certificate when testing omission of the new one. |

## What the actual program must prove

`decision-exact` proves both directions between the accepting receipt
and independently stated permission and stage prerequisites.
`certify` takes the computation equality on the actual return value.
It constructs the stronger certificate using AIV02 and AIV06.
`derive` reaches `verify` for a proof and `attest` for a tested result.
These supply AIV03, AIV01, AIV04 and, at tested stages, AIV05.
`untested` excludes every tested stage on a build-only submission.
This structure avoids assuming its own release conclusion. The host
still authenticates the arguments.

The checker needs a protected Rattle clause about the actual returned
receipt and decoded inputs. `Certificate` lives in `Type 1`. The pinned
upstream example `rattle/tests/programs/levels/inherits/src/lib.rt`
uses an explicit level parameter, a lower bound of one and `logic l`
for a clause at this level. Verify the smallest real caller and clause
through this boundary. Check the relationship between each finite slice
and its logical list, exact lengths, all reads and return fields.
A ghost record supplied independently of the executable fields would
sever that relationship.

## Mathematical controls

I reviewed the appended proof clients at SHA-256
`0d68a20d0043359c059e54ad154ec53539cae07b8f8e145bd51051d8105c516c`.
The recorded developer run in
`out/input/antt-local/general/decision/draft-uncached.log` used the
following command with the G7 source identified above.

```sh
toolchain/dev-antt.sh --crate acceptance acceptance/specs/Decision.antt -j 1 --no-cache
```

The log reports 302 declarations admitted, zero rejected, zero with
holes and exit 0. I checked the log and the source of the clients.
They establish the following limited results.

* Each of the six stages has an accepting abstract input, including
  both standalone and B15 profiles. Clean replay examples retain the
  source identity and profile with distinct run and payload identifiers.
* `concrete-upgrade` consumes `certify` and `admission` on a positive
  build. Its interpretation relates the two proof rows to the G7
  register read and write laws. `example-records` and `example-sound`
  construct the premises on that specific domain.
* `existing-example` uses the resulting preservation theorem over old
  commands. `changing-example` separately exhibits a formerly missing
  method that can now commit a transition.
* The graph client reaches the insertion through a structural dependency
  and returns to the original root. A read, refusal and approved edit
  exercise both branches of the modeled transition.

These are mathematical inputs. No application, checker executable,
host-side authorization or release result follows from this log.

I also checked the archived control materials under
`out/input/antt-local/general/decision/0d68a20d0043/`. All ten input
digests, 39 control digests and 18 additional deletion-control digests
matched the respective manifests. I compared the actual changes and
diagnostic records.

* The unchanged source matches the reviewed module. The `refusals3`
  source adds 101 named reductions. All 403 declarations passed in its
  developer log. In `forced` the only changes from that source set the
  101 expected reasons to zero. The raw type mismatches agree with each
  exact listed name and original nonzero reason. The two earlier fixture
  attempts with construction errors provide no credit.
* `remove-AIV*` breaks references intentionally. The separate
  `absence/controls/delete-AIV*` copies each delete one entire theorem.
  Logs identify the affected call in `verify` for AIV01, AIV03 and AIV04,
  `certify` for AIV02 and AIV06, and `attest` for AIV05. The overlap and
  redirection exercises fail in `example-local`. These checks exercise
  mathematical dependencies. Live executable removal and substitution
  still require separate tests at every consuming interface.

## Protocol and binding review

The [private protocol](../../acceptance/README.md#private-protocol-v1)
at README SHA-256 `64952a4b6744eac25d22de3b7a06a00759b89b58db580c9e71f7bc76adb87936`
distinguishes process failure from refusal, binds the stage and raw
request identifiers and requires exact framing. I checked the tuple
projections against the ordered fields. Excluding vector elements but
including their counts, the common request contains 64 words. Artifact
and suite shapes add 37 and 97 words respectively. Each proof row adds
24 and each check row 26. Check lengths before allocation, all oversized
and truncated cases, decimal overflow, LF and EOF. Reject noncanonical
unused roles in the adapter. The mathematical relation ignores them.

The source-only authorization scope avoids requiring generated files
before generation. Freeze and reauthorize the complete measured inputs
before verification. The host owns authentication of all role records,
reviewed sources and identities, as described in the protocol.

In the evolving [Rattle source](../../acceptance/src/main.rt) at SHA-256
`35522cdb2a9ccc47b23b9ddf6be0e5dc18f2abb011af01f1f0e18cfa051de0e8`,
`finish` has the explicit level and a conditional helper contract.
The [final predicate](../../acceptance/specs/Lib.antt) projects the typed
packet onto the decision. The actual checked caller still needs to
derive the header, permission and stage-failure equalities from that
packet and establish `Answer` on its exact output. Stage an exact copy
of the protected G7 module when resolving `pub mod Generality`. Require
the actual full dependency closure and published checker identity.
This static review leaves the compiled binding and integration open.
