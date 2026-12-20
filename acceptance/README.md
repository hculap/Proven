# Proven acceptance checker

The G8 checker separates a **trusted operator**, a caller's proposal,
and records derived from actual execution. Rust owns the only controller
used by the CLI, MCP and CI. The controller must require an authenticated
positive receipt for its exact action. It cannot infer acceptance from
the process exit status, a report, a diagnostic or an earlier stage.
See [G8](../docs/POC-AGENT-SCOPE.md), [G9](../docs/POC-TRUST-SCOPE.md),
[PRD §15.2 and appendix C](../Proven-PRD.md) and the
[technical review](../docs/reviews/aiv-design.md).

## Authority and identity

The protected operator selects the checker binary and reviewed source,
the baseline, policy, approvals, project and profile, rights and current
snapshot before reading suggested changes. Pin the verified checker and
its build evidence independently of the current application. Only the
operator may open its private process and supply a request. A model,
project, tool argument or candidate cannot supply the authority records.
Never expose this low-level protocol as an MCP command.

Resolve all identifiers in **one shared, injective, typed table** per
invocation. Equal values of one type map to exactly the same number
across both the trusted and observed records. Unequal values cannot share
an entry. The table stores full source values, digests and canonical role
bindings. A token must never be a truncated hash. Reserve zero for
absence. Allocate object identities densely with slot zero reserved.
Preserve the exact canonical table and raw evidence in the protected run
record. A transient number on its own has no meaning in another process.

The nonce and request fields are raw, nonzero, externally unique u64
identifiers. The host chooses them outside this table, records their
association with the complete canonical input and grants one use. It
rejects reuse, stale responses, concurrent confusion, conflicting evidence
and exhaustion. The requested operation includes its precise target,
checked input identity, caller and command. Rust retains this mapping,
including the stage and checker digest, independently of any response.

## Private protocol v1

One process, one bounded request on stdin, one response on stdout.
Use ASCII decimal u64 words with no sign and no leading zeros except
the single word `0`. Use a single ASCII space between adjacent words.
A single LF immediately follows the last digit, then EOF. Reject CR,
extra whitespace,
trailing data, overflow, unknown discriminants and an incomplete frame.
The maximum request is 16,777,216 bytes including the LF. A vector
`[T]` is a word giving its element count followed by exactly that many
records, each in the order shown. Validate each length against available
input before allocation or indexing. A representation or size failure
cannot grant permission.

```text
1 stage nonce request World Authority Proposal shape Tail
```

All names in the following table expand in place, without labels or
punctuation. Capitalized record names are ordered groups of words.

| Record | Ordered fields |
| --- | --- |
| Scope | project profile inputs revision run |
| Seal | verdict publication verdictBytes publishedBytes elf |
| Bound | Scope Seal |
| Trust | project profile policy specification permissions roots checker scheme transport overlay |
| Node | key role operation formula target arguments edges source effects |
| Insertion | index key operation |
| World | Trust [Node] [class] [extra] [Insertion] |
| Effect | target access |
| Authority | Trust liveScope reviewedScope active isolated [Effect] |
| Proposal | stage Scope request [Effect] measuredWorld |
| Evidence | Node Bound status full executed production log |
| Build | beforeScope afterScope verdictBound publishedBound transport [Evidence] |
| Links | probeBound extensionBound reproductionBound replayBound transcript [trace] |
| Check | key parentBound subjectBound payload status full executed log |
| Assessment | liveBound tested transcript finalScope [Check] |

The leading `World`, header and `Authority` are independent trusted
inputs. Together the header and authority form `Decision.Grant`.
The operator constructs `Proposal` from the exact requested action and
a measured private snapshot. It compares all effective writes, including
path and permission changes. The authority's trusted `Seal` and `Links`
in the tail come from independent observers. The application cannot
declare its own build, links, tests, executable or policy valid.

| Shape | Tail | Permitted stages |
| --- | --- | --- |
| 0 | Empty | 1 authorization and 2 read-only display |
| 1 | Seal Build | 3 verified artifact |
| 2 | Seal Links Build Assessment | 4 strict profile, 5 original native release and 6 public release |

For an inapplicable role in `Links`, use the primary `Bound` in that
slot. Standalone assessments use no auxiliary roles. B15 uses the probe.
Both releases use all roles. The trusted adapter must reject noncanonical
unused roles before sending the request. The mathematical relation
intentionally ignores those slots. Its non-vacuity clients include
other values there. No missing or conflicting required role may be
filled from the primary record.

```text
1 stage nonce request reason
```

A completed decision has process status 0 and exactly this response.
Reason 0 means positive **only for that stage**. Reasons 1, 2, 3 and 4
mean authority, shape, build and test refusal respectively. A framing
error has status 2. A transport or internal process failure has nonzero
status. The operator requires a successful exit, exact canonical bytes,
matching version, stage, fresh nonce and request, expected checker
identity and a private read channel. It treats an absent, malformed,
truncated, late or substituted result as a failure even if an earlier
invocation succeeded. Keep the underlying diagnostics. Map these internal
results to the CLI's exit priorities separately.

## Authority columns and action stages

* Scope binds the project namespace, verification profile, canonical
  input map, trusted revision or exact overlay revision and run ID. The
  complete manifest includes generated outputs, tools, settings,
  dependencies, tests and all protected inputs from appendix C. A
  pre-generation authorization uses a distinct source-only scope. It
  explicitly records absent generated slots. After generation, the
  controller compares the generated outputs, measures and freezes the
  complete reviewed snapshot and requests a fresh execution grant before
  verification or any positive build assessment. It measures again before
  and after each acceptance-relevant action. A changed input requires
  fresh review.
* Trust names the protected policy, specification closure, permissions,
  release trust roots and checker. Scheme 1 selects an independent
  project. Scheme 2 adds the B15 profile. Transport 1 means native
  Rattle. Transport 2 requires separate evidence of the PRD bridge
  exception and cannot pass either release stage. Overlay 1 means a
  frozen project and 2 an independently preapproved additive overlay.
* A private active grant carries the exact action and effect vector.
  The first effect is the primary command. Only the operator can grant
  execution and establish `active = 1` and `isolated = 1`. Recheck
  revocation, project identity, trust review and permissions before
  launch. Read-only inspection has a separate grant. It may inspect
  unreviewed content as data and can never execute it.
* Object classes form a dense table indexed by canonical object ID.
  Slot zero must be zero. Class 0 is denied, 1 read-only, 2 controlled
  execution, 3 handler body, 4 ordinary proof, 5 additional test, and
  6 a previously approved declaration and matching definition in an
  isolated overlay. Every assigned object permits authorized reads.
  Execution and writes require their exact class. Class 6 additionally
  requires overlay 2 and its exact current insertion records. It confers
  no policy-edit authority. Never grant two identities to aliases of
  the same object. Treat links, escaping paths, stale grants and changes
  outside the actual allowed effects as denials. Measure the resulting
  world on the staged snapshot before committing any allowed change.
  Keep denied writes in isolation.
* World comparison covers all trust fields, the complete canonical
  dependency list, object classes, project check vector and insertion
  list. A new standalone project starts from an independent SDK template
  after a collision check. Creation grants no rights over an existing
  baseline. Changes to trusted semantics go through the two distinct
  external reviewers in PRD §11. An agent action cannot perform that
  transition.

| Stage | Required checks and use |
| --- | --- |
| 1 | Exact grant, effective changes, isolated reviewed snapshot. Authorize one action before running any candidate, script, generator or verifier. No proof or test claim. |
| 2 | Read-only access for discovery or a working report. Preserve stale and incomplete records as diagnostics only. |
| 3 | Full production proof and independently observed verdict, publication and payload identity. Required for strict prove, build, dev and artifact reuse. A positive proof alone does not establish a test result. |
| 4 | Stage 3 evidence plus the current profile's exact checks, live production executable and authenticated transcript. A diagnostic subset cannot discharge a full check. |
| 5 | Native frozen B15 baseline, T01–T14 with linked extension, reproduction and replay, and G1–G6. Only this protocol can award original FULL. |
| 6 | Stage 5 requirements plus SDK01–SDK06, G7–G9, AG01–AG06 and SI01–SI05. Keep the original result separately. |

Do not require a phase to attest to its own receipt. A checked build
is privately staged through verdict and publication before the host
exposes the accepted path. Mutation launch uses that checked baseline
and its applicable unmodified tests. The final strict profile additionally
requires the isolated mutation results. A signed release candidate and
the complete benchmark and verification evidence are prerequisites of
the final aggregate public assessment. No future signature or aggregate
assessment is a prerequisite of an earlier action.

## Proof roles

The operator derives the complete protected closure from the independently
reviewed declaration, imports and binding map. A row is keyed by a strictly
increasing positive item identifier. Its ordered columns bind the exact
operation, proposition and dependencies, called symbol, direct argument
correspondence, resolved outgoing edges, protected source location and
access or effect description. Resolve every edge against the original
source graph. Check completeness of the root set independently. Cycles
and shared definitions are allowed. The mathematical induction uses local
root membership and closure under each edge. It cannot detect a host
silently discarding imports before mapping.

| Role | Required status | Interpretation |
| --- | --- | --- |
| 1 | 1 | Complete production proof of the required claim |
| 2 | 2 | Executed structural check of a protected production dependency |
| 3 | 1 | Complete local G7 extension proof for a named insertion |

The reserved unsuccessful proof status codes are 0 absent, 3 open,
4 assumed, 5 partial and 6 error. Never coerce an unknown result into
a successful category. For every admitted row require `full = 1`,
`executed = 1` and `production = 1`. Each flag is a measured fact from
the trusted verifier or policy audit. Zero means absent or negative.
Structural records describe the explicit production dependency audit.
Their evidence must show the exact binding and scope of the executed
audit. They cannot discharge a business claim. CI configuration, negative
controls and test expectations remain in the protected policy roots
even when they are outside the production proof closure.

Check every `Insertion` against the independently authorized new route.
Its **zero-based** index selects the exact protected role-3 row with the
same item key and operation ID. The list is strictly ordered by item key.
Authenticate one unique active record for every inserted operation,
including all intermediate enabled-list identities for multiple additions.
A prior extension certificate retained by the base cannot cover a new
one. Reject an empty active list and any missing, moved or downgraded row.
Keep expanded variant coverage as separate reviewed obligations in the
extension graph, including V08 and V10 in addition to V11 for T13.
Retain the protected old declarations and meanings from before the trial.

Build records identify actual actions, their arguments, output paths and
digests. The verdict and publication records join independent observations
after both actions have executed. Follow the actual verdict-to-publish
edge. With the pinned build, verdict payload, published bytes and ELF
identity must agree. Reconstruct the verified and published bindings
independently. Never fill them all from the final executable. Preserve
absence reasons, source and generated spans, exclusions, assumptions and
all detailed diagnostics for the report. An incomplete graph or a
development or cached-only result cannot become a positive proof record.

## Test roles

The protected operator authenticates an exact **ordered** vector of
per-role records independently of the submitted checks. Bind each trace
to the parent, compatible stage, key, all required subjects and payloads,
status, controls, raw logs and any linked evidence. Different records may
share a raw log. The trace token refers to the authenticated role record.
The same rule applies to the actual live transcript. A positive row
requires `status = 1`, `full = 1`, `executed = 1` and the exact nonzero
evidence token. A failed, absent, skipped, partial, substituted or stale
record cannot pass. The assessment also independently requires a live
production test of the exact published ELF, followed by final input
comparison.

| Keys in required order | Presence |
| --- | --- |
| 1 through 12 | B15 and both releases, corresponding to T01–T12 |
| 13, 14, 114 | Both releases, covering T13, T14 base and T14 extension replay |
| 101 through 106 | Both releases, G1–G6 |
| 107 through 109 | Public release, G7–G9 |
| 201 through 206 | Public release, SDK01–SDK06 |
| 301 through 306 | Public release, AG01–AG06 |
| 401 through 405 | Public release, SI01–SI05 |
| Strictly increasing `extra` keys above 1000 | Appended for each assessed project. Standalone projects require a nonempty protected vector including their generic core checks. |

Role 8 binds a different, checked instrumented executable. Validate the
exact authorized instrumentation diff and the separate live production
tests. Role 10 names the passing baseline. Its authenticated trace includes
isolated unchanged, semantic, syntax, binding and guard controls and
their exact classifications. An intentionally rejected mutant requires
no runnable executable. Role 13 consumes the independently frozen trial
and overlay. Roles 14 and 114 cover the separate clean reproduction and
extension replay. These three roles have distinct run identities from
each other and the original. Require matching deterministic artifacts
and decisions and preserve and explain any allowed ELF differences.
A coincidental project or profile match is insufficient to authenticate
their sources.

The remaining roles carry the parent executable identity for lineage.
For example the SDK, signing and benchmark evidence concerns its own
archives, installed tools, trials and independent programs. Authenticate
all those subjects against the trusted release inputs, including the
precise SDK build. The parent digest alone cannot establish their
identity, success or execution.

## Formal boundary

[Decision.antt](specs/Decision.antt) defines the executable mathematical
decision and a separate predicate for each stage. The bidirectional
`decision-exact` rules out a permanent refusal as well as over-acceptance.
The output contract `Certificate` requires all the following consequences.

| Theorem | What it establishes under the modeled interface |
| --- | --- |
| AIV01 | Per-record authentic derivations and sound verification yield the independently interpreted contracts for the exact bound implementation. |
| AIV02 | Every protected row survives unchanged at its original index and every dependency reachable along a finite path remains present. |
| AIV03 | Each required proof has a complete current row. The count and reverse correspondence exclude extras. |
| AIV04 | Local extension facts derive `Generality.historical` for every registered insertion, including preservation on unchanged matches. |
| AIV05 | Identity continuity from scope, verdict and publication through each tested role and final measurement, with explicit distinction between production and linked child subjects. |
| AIV06 | Every finite history of the modeled allowed or refused attempts preserves the protected world and bounds authorized effects. A distinct external review transition requires two different reviewers. |

For AIV01 the external interpretation must resolve each row to its
actual protected formula at its executable subject. Unknown identifiers
have no derivation. For AIV04 use the original typed declarations,
candidate mapping, combined application, exact fresh operation,
handler and validator identities, reviewed formulas and independently
checked plan. Require the local agreement, admissibility, unchanged
operations, fresh validator and handler contracts and alignment in the
actual proof closure. Never supply an unrelated example, trivial
predicate, assumed dispatcher equality or summary flag as that proof.

The checker reasons about supplied identities. The trusted boundary
includes Rust extraction and framing, canonical interning, evidence
authenticity and complete root derivation, review and permission
administration, digest identity, process and filesystem isolation,
compiler and kernel, operating system and externally enforced CI.
Unrestricted shell behavior and language model behavior are outside
AIV06. Raw protocol and host integration require independent execution
tests. Positive examples in the AnTT source only witness mathematical
non-vacuity.

## Program and operator handoff

The Rattle binary uses [the typed entrypoint](src/main.rt) and a
[bounded stdio parser](src/protocol.rt). The checker implements
`evaluate` over the decoded packet. It computes the phase tag,
permission and evidence result from actual field comparisons and
decreasing scans. The receipt helper consumes those results. Its
conditional `Finish` contract is insufficient by itself. The caller
must discharge its three correspondences and return the unconditional
`Answer` for the supplied packet, including the `Certificate`.
[Binding.antt](specs/Binding.antt) projects every tuple field explicitly.
[Lib.antt](specs/Lib.antt) maps the native phase and body variants.
[Invariants.antt](proofs/Invariants.antt) connects each unconsumed slice
to the original input. The [proof module](proofs/Lib.antt) ties these to
the generated obligations. No receipt comes from a field of an incoming
packet. The stdio boundary still requires independent process tests.

The module imports the single protected [G7 source](../framework/specs/Generality.antt)
by staging an exact copy under the `acceptance` crate's logical root.
The operator hashes and checks the original and the staged copy. Include
both paths and the source mapping in the protected inputs. From the
repository root, after [the local developer setup](../toolchain/dev-rattle.md),
a developer can use the following checks on reviewed source.

```bash
set -eu
mkdir -p out
stage=$(mktemp -d out/acceptance-XXXXXXXX)
cp -R acceptance "$stage/acceptance"
cp framework/specs/Generality.antt "$stage/acceptance/specs/Generality.antt"
cmp framework/specs/Generality.antt "$stage/acceptance/specs/Generality.antt"
sha256sum framework/specs/Generality.antt "$stage/acceptance/specs/Generality.antt"
toolchain/dev-antt.sh --crate acceptance acceptance/specs/Decision.antt -j 1 --no-cache
python3 -IB toolchain/dev-rattle.py mir "$stage/acceptance" --name acceptance
python3 -IB toolchain/dev-rattle.py trial "$stage/acceptance" --name acceptance
python3 -IB acceptance/tests/cases.py vectors --out "$stage/vectors"
```

These commands provide diagnostics and synthetic protocol fixtures only.
In the verified external Bazel module, stage the same reviewed package
at `acceptance/` including its G7 copy. Select `//acceptance:acceptance`
for the pinned full-program build with `--define checked=off`. Retain
the actual action graph, execution records, theorem closure, dependencies,
verdict, publication and file hashes under the independently trusted
release procedure. The controller must authenticate the binary before
any live checks. Use an isolated work directory and the observed digest.

```bash
python3 -IB acceptance/tests/cases.py run \
  --binary "$CHECKED_ELF" --sha256 "$PUBLISHED_ELF_SHA256" --out "$FRESH_CAPTURE_PATH"
```

The engineering driver captures the exact request, expected response,
raw output, exit, duration and case result. The `vectors` action omits
execution and records `NOT_RUN`. For example, the synthetic read-only
case `pass-read` sends this one line.

```text
1 2 291 292 7 2 8 9 10 11 12 2 1 1 3 1 1 11 21 31 41 51 61 71 2 2 12 22 32 42 52 62 72 3 3 13 23 33 43 53 63 73 7 0 1 2 3 4 5 6 2 1003 1008 0 7 2 8 9 10 11 12 2 1 1 7 2 30 130 101 7 2 30 130 101 1 1 1 1 1 2 7 2 30 130 101 292 1 1 1 7 2 8 9 10 11 12 2 1 1 3 1 1 11 21 31 41 51 61 71 2 2 12 22 32 42 52 62 72 3 3 13 23 33 43 53 63 73 7 0 1 2 3 4 5 6 2 1003 1008 0 0
```

Only this matching response with successful process exit and external
challenge verification can attest to the permitted read for that case.

```text
1 2 291 292 0
```

The independent release controls must also remove the decision, swap its
binary, lose or replay its receipt, change the stage, and alter the
trusted role map on every CLI, MCP and CI acceptance path. Exercise
aliases, cross-project evidence and a different SDK against identical
parent results. Verification and process tests on this checker alone
cannot establish that all clients enforce it.
