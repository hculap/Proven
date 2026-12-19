# G9 · Specification integrity and developer trust

**Mandatory for the expanded public PoC. Status PENDING.** The owner
requested this addition on 19 December 2026. Preserve the original
[PRD](../Proven-PRD.md) and [backlog](../Proven-Backlog.yaml) as versioned
inputs. Report their outcome separately. Public demo acceptance requires
native FULL, [SDK01–SDK06 and G7](POC-SDK-SCOPE.md),
[G8](POC-AGENT-SCOPE.md) and G9.

## Required checks

| ID | Owner and scope | Acceptance evidence | Status |
| --- | --- | --- | --- |
| SI01 | Domain owner reviews intent | Human-readable contracts, boundary cases and recorded decisions tied to the exact reviewed definitions | PENDING |
| SI02 | Verification reviewer checks non-vacuity | Checked witnesses for the input domain and every required business outcome, with negative controls | PENDING |
| SI03 | Domain owner and verification reviewer assess semantic changes | Independent baseline comparison, reviewed differences and rejection of unauthorized changes | PENDING |
| SI04 | Release maintainer verifies distribution | Signed release manifest, verified downloads, SBOM, provenance, compatibility and clean installation and update checks | PENDING |
| SI05 | SDK maintainer measures developer experience | Reproducible cold and warm timings from the shipped SDK with raw measurements and cache controls | PENDING |

### SI01 · Review intent before implementation

For each application operation, describe the domain, accepted inputs,
preconditions, result and error variants, effects, unchanged fields and
assumptions in plain language. Link each statement to the actual formula,
imports, operation and source revision. Generate examples at and on both
sides of each relevant boundary. Compare them with independently authored
expectations. Include the exact-stock case for Inventory.

Record who approved which semantics and the evidence reviewed. Reuse an
existing decision only for the scope it actually covers. Flag missing
or conflicting decisions. A verifier can establish a formula. The domain
owner decides whether it captures the intended rule.

### SI02 · Demonstrate that required cases can occur

For each required business decision, supply a concrete state and input
and check in AnTT that they satisfy the protected premises and select
that decision. Check that the initial state satisfies the invariant.
For claims about reachability from initialization, provide a finite trace
of the same checked transition relation from that state. Distinguish such
traces from examples over arbitrary invariant-satisfying states. Keep
malformed byte cases in the independent wire suite.

Run isolated controls with contradictory bounds, a precondition excluding
exact depletion and a missing required branch. Require a specific
diagnostic and retain the unchanged positive control. A timeout or
unsolved witness leaves the obligation open. It cannot establish
impossibility. Link the checked witnesses to the application's actual
proof closure and full verdict.

### SI03 · Review semantic differences

Compare the candidate with a trusted revision outside the working branch.
Show old and new ranges, preconditions, outcomes, effects, invariants,
permissions, route bindings and transitive definition changes. Identify
added, removed and moved items. For a known change in behavior, show
an input and both outcomes. Mark unresolved comparisons explicitly.
Do not infer equivalence from sampled agreement.

Exercise a change from inclusive to exclusive comparison, a changed
imported definition and a local self-approval. Show the affected clause,
the boundary witness where applicable and the policy refusal. Semantic
changes require separate domain-owner and verification reviews under
PRD §11. Freeze approvals before the measured trials. No mid-trial help.

### SI04 · Verify the SDK that users receive

Publish a signed release manifest binding each archive to its digest,
target platform, source revision, compiler and CLI identities, dependency
locks, component licenses, notices and machine-readable software bill of
materials (SBOM). Document the trusted verification key through a channel
independent of the downloaded archive. Record compatibility across Proven,
Rattle, AnTT and build tools. Keep signing credentials outside test jobs,
agent workspaces, source and logs.

Verify signatures, digests and compatibility before installation or
replacement. Exercise a clean install and a controlled update using
authenticated packages. Refuse tampered bytes, an invalid signature,
an untrusted key and incompatible versions. Confirm a rejected update
leaves the working installation intact. Compare independent builds under
the original reproducibility rules and explain any permitted differences.

### SI05 · Measure the public workflow

Time the following milestones with the installed release candidate.

1. Download and installation, reported separately.
2. Project creation through the first correct local HTTP response.
3. First full verification and build, including publication of the ELF.
4. A single-function edit through its first actionable diagnostic and
   through a successful incremental recheck after repair.
5. Full verification after the edit, plus diagnostic latency as observed
   through the CLI and MCP for the same fixture.

Record host, SDK version, run IDs, exact commands, clock, input hashes,
cache contents and origin, raw samples, peak memory, failures and any
queue time. Separate cold and warm runs. Report bootstrap separately from
the user installation path. Show that changing a protected dependency
invalidates stale results and that cached work cannot masquerade as an
executed proof. Publish actual timings without inventing a speed target.

## Release decision

Record each SI result, reviewer or operator, command, revision, run identity,
artifact links and remaining gaps in the acceptance ledger and both report
views. Distinguish human review, formal proof, execution tests and timing
measurements. G9 passes only with evidence for all five checks. Missing
signing access, unresolved intent or absent evidence remains an explicit
blocker. This scope adds no public deployment, cross-platform runtime,
HTML dashboard or FastAPI comparison requirement.
