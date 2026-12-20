# Independent review of the native acceptance checker

**The verified typed decision supports AIV01–AIV06 within the stated
model. AG05 remains open at the consuming commands.** The verified
function returns the decision it computes on the decoded inputs. The
separate native process tests cover framing and a Rust caller using
synthetic evidence. They do not establish that each real CLI, MCP and CI
path obtains and consumes a decision over the right independently derived
inputs. This review grants no release or baseline approval.

## What changed since the design review

The [earlier review](aiv-design.md) left the caller's unconditional
postcondition open. I inspected the [actual entrypoint](../../acceptance/src/main.rt#L813),
[binding](../../acceptance/specs/Binding.antt#L18),
[packet projection](../../acceptance/specs/Lib.antt),
[proof](../../acceptance/proofs/Lib.antt#L34),
[scan invariants](../../acceptance/proofs/Invariants.antt),
[decision](../../acceptance/specs/Decision.antt) and the staged shared
[Generality module](../../framework/specs/Generality.antt). I also replayed
the native evidence below. The reference criteria are
[G8](../POC-AGENT-SCOPE.md), [G7](../POC-SDK-SCOPE.md),
[G9](../POC-TRUST-SCOPE.md) and [PRD §15.2](../../Proven-PRD.md#152-ci-and-strict-mode-enforcement).

The [build pin](../../toolchain/cycle/acceptance.lock.json) identifies
[gh-50557174663-1](https://github.com/hculap/Proven/actions/runs/50557174663)
at `20fba450a6ca98df2703015e5ff583c78a00befc`. Under
`out/input/50557174663/review/evidence/acceptance`, the source hashes
below are from `sources.json` and the executable identity is from
`checked/binding.json` and `observation.json`.

| Subject | SHA-256 |
| --- | --- |
| Actual `src/main.rt` | `c474c8019727606362274782ee863e5ffe364e0b58b3ad5dc7aaa5d0a634c170` |
| `specs/Decision.antt` | `0d68a20d0043359c059e54ad154ec53539cae07b8f8e145bd51051d8105c516c` |
| Original and staged `specs/Generality.antt` | `23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648` |
| Authenticated checker binding | `1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67` |
| Verdict payload, publication, archived and tested ELF | `c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d` |

```bash
python3 -IB toolchain/cycle/checker_replay.py out/input/50557174663/review
```

Replay passed for invocation `e61dc357-ce81-4536-83bd-88141367b6a5`.
`checked/build.command.json` selects `//acceptance:acceptance` with
`--define checked=off`. The binding and execution records show successful
uncached bodies, program and validation theorem actions, verdict and
publication. The lock records 51 reused authenticated upstream actions.
The binding lists no axioms and retains the core, alloc and std exclusions.
The engineering replay also matched its own 152 typed and 26 malformed
cases. This operator replay and the independently authored suite below
have separate oracles.

## Proof boundary and stage meaning

In the pinned source, `#[total] evaluate` uses explicit level `l ≥ 1`.
It computes the phase code, full permission and stage failure from the
same packet. Its clause is `specs.Answer x.now result`. The proof supplies
the header equality and the two computed equalities to `Finish.proof`.
The conditional helper by itself could consume invented operands.
Here the three equalities come from the calls in the actual body.
The casts for insertion and object slots are checked on the target.
The slice invariants tie remaining elements and decreasing scans to the
original ordered vectors, including unequal lengths.

In **D** = [Decision.antt](../../acceptance/specs/Decision.antt),
`decision-exact` at D1560–1571 proves both directions between an accepting
receipt and the requested stage with `Permission` and `Further`. The
non-Boolean specification separately states these predicates.
`Certificate` at D1669–1697 requires output equality, the equivalence,
admission consequences and finite histories. `certify` obtains retention,
then `derive` selects the consequence. In particular `verify` provides
the proof consequences, `attest` adds continuity, and `untested` at
D1710–1719 rules out promotion of a build-only body to a tested result.
Permission and read-only stages convey no proof or test claim.

| Claim | What the proof actually derives | Remaining operator duty and a distinguishing control |
| --- | --- | --- |
| AIV01 | D1386–1421 and D1599–1621. For a required claim, obtain its current indexed proof, apply `Authentic` to that very record, then `Sound` to the derivation. Transport the resulting defined contract along exact node and subject equalities. These premises are local to the row. | The operator gives each node its real proposition and authenticated derivation. A different positive log number can still pass the arithmetic check. Compare the complete role-specific record to an independent root, including the resolved implementation, clause and actual arguments. Try an equivalent different symbol. |
| AIV02 | D465–479 and D735–754. `Roots` supplies root membership and closure under one resolved edge. Induction covers any finite dependency path, including cycles. Protected-list equality transports membership at the identical index. | A resolver returning no edges hides an import from both views. Derive and compare actual roots, imports, source spans, targets, access and dependency edges outside the candidate. Exercise omitted clauses and induction moved to test-only code. |
| AIV03 | D891–1023. `Current` binds node, artifact, exact status, full scope, execution, production and a nonzero log. Claim and extension roles require proof status. Only a structural role accepts structural status. Ordered pairing, both index directions and count exclude omissions and extras. | Derive the role from trusted policy and the status from actual actions. Reject a filtered, open, assumed, partial, errored or wrongly classified production result. A structural row requires its own executed audit. |
| AIV04 | D368–418, D1354–1384, D1422–1430 and D1574–1621. Each active insertion selects a role-3 row at the exact index, key and operation. `Meaning.local` supplies local agreement, admissibility, unchanged handlers and validators, fresh validator and contract, and plan alignment. `preserve` invokes G7 `historical` to derive preservation. | Authenticate every fresh operation, intermediate list, original declaration and embedding. A nonempty proper subset of the actual insertions can still pass when both lists omit the same insertion. A different mathematical application cannot justify a real change. Exercise overlap and redirection with the old source independently frozen. |
| AIV05 | D852–878, D950–988 and D1026–1347. Verdict payload equals publication and ELF. Both build observations and the final scope agree. The live executable and transcript are bound. Each required role has an exact parent, selected subject, payload and corresponding ordered trace. The native and expanded stages require distinct trial runs and a different instrumented ELF. | Build the two action records from independent observations and follow the real execution edge. Authenticate the probe diff, clean input identities, child evidence, test logs and actual SDK. A reproduced input changed consistently in both copies can pass the numeric check. A parent ELF cannot identify a separate SDK archive. |
| AIV06 | D550–834. `Permission` includes the primary mode, exact ordered rights, class bounds, scheme and overlay conditions, grant and measured protected world. `after` selects the measured world on permission and the original on refusal. Case analysis and induction preserve every prefix and bound actual modeled effects. `OwnerChange` requires different reviewers with evidence over both worlds. | Check aliases, actual writes, privilege, isolation, freshness, revocation and human identity externally. A positive integer cannot ensure a unique challenge. A refusal must prevent the real effect. Arbitrary shell operations and model behavior are outside the theorem. |

`read-example`, `authorize-example`, the artifact, standalone, B15 and
release examples, `concrete-upgrade` and the cyclic graph client at
D1722 onward demonstrate mathematical non-vacuity. They do not
authenticate an external evidence provider.

I also checked the archived developer controls against
`out/input/antt-local/general/decision/0d68a20d0043/{inputs.sha256,controls.sha256,absence/controls.sha256}`.
The unchanged source matches D. The deletion logs report the missing
theorem in `verify` for AIV01, AIV03 and AIV04, in `certify` for AIV02
and AIV06, and in `attest` for AIV05. Inspecting the actual
`controls/{overlap,redirect}/change.diff` matters. The first reuses an
existing key as fresh. The second changes the supplied alignment proof.
Both fail in `example-local`. Still exercise a **different fresh key with
an overlapping route** and a **changed executable call target**.

## G7 foundation

In **G** = [Generality.antt](../../framework/specs/Generality.antt), the
catalogue and arbitrary finite list of enabled keys are inputs. State,
candidate and key-indexed outcome types can vary. The empty list retains
global schema obligations. Constructive examples include unrelated state
and response types and the register extension with a prior revision.

* **U01** at G595–685 and G727–835 checks syntax, references, exported
  signatures, ordered path fields, access and compatible templates.
  Pairwise compatibility excludes normalized collisions and permits
  identical templates only across distinct methods. Construction gives
  coverage in both directions. The row-wise `Aligned` premise of
  `instantiate` yields equality by induction.
* **U02** at G1043–1067, G1279–1295 and G1595–1642 relates selection to
  hits and exact allowed methods. It preserves extracted slots and the
  projected request. Invalid input, a missing path and an unavailable
  method give no domain event and unchanged state. The independent
  `InputSpec.project` and `permits` matter. For example, an always-empty
  projection with a rejecting validator would make the positive-input
  implication vacuous. Compare the complete protected field map to the
  real candidate and prove witnesses with concrete values.
* **U03** at G1732–1755 and G1808–1958 uses local handler, typed reply,
  safe proposal and initial invariant evidence. Calls and commits are
  explicit lists, so writing an equal value still counts as a commit.
  The construction produces histories and induction preserves the
  invariant. Actual process entry counts still require binding and tests.
* **U04** at G2160–2214, G2344–2370 and G2605–2660 retains old matches,
  including invalid inputs. Newly matched paths and newly available
  methods may change earlier errors. `Agreement` compares the separately
  typed frozen revision with the restriction of the new one. The
  restricted history equality covers that restriction. Extending the
  plan preserves old matches and unrelated misses, without asserting
  unchanged behavior for every previously unmatched command.

I checked `out/input/antt-local/general/23631b5cb5ff/SHA256SUMS`,
the two byte-identical positive inputs and each archived exit status.
Both unchanged checks passed. The 19 altered probes were rejected.
For example, the `historical-rule` log identifies `reg-agreement` and
`duplicate-commit` distinguishes two equal writes from one. These are
development controls on mathematical inputs.

The common source was verified as a checker dependency. Each application
still needs the specific instance and a proof binding the actual dispatcher,
plan, effects and source values. For example, G627–630 checks the schema
operation's identity and shapes. [Manifest validation](../../tools/proven/src/manifest/validation.rs#L487)
requires a literal schema path at that layer. The approved
[intent](intent-v1.md) specifically requires GET `/openapi.json` for the
reviewed applications. Freeze that path and compare actual bytes independently.
Also remove the shared theorem, omit a route, substitute a symbol or value
and attempt a forbidden write separately. See the [M2 review](m2-verification.md)
for the limits of the original typed Inventory caller.

## Independent execution evidence

The [private process boundary](../../acceptance/src/protocol.rt) reads
one frame. Input is canonical decimal u64 words, one space between words,
one LF then EOF, at most 16,777,216 bytes including LF. Decoding validates
counts against remaining input. The entrypoint at
[main.rt](../../acceptance/src/main.rt#L826) returns 2 on framing failure,
6 on I/O failure and 0 after writing a completed decision. A completed
negative decision also exits 0. Protocol I/O, parsing and the host's
consumption of the response are outside the typed `Answer` clause.

The independent [driver](../../tests/decision/README.md) ran on
[gh-50559339909-1](https://github.com/hculap/Proven/actions/runs/50559339909)
at `212e3e491fa92284ad3be2108d06fd9ee7d686d3`. I checked the operator's
`out/input/50559339909.review.json` against the local archive and manifest,
verified the manifest entries and replayed every independent vector.
The archive SHA-256 is
`1051bbf3d4cdb9c62598af3aefb51f29b4ab8b07c2bacacbe5d501c48e010270`.
The checker pin above is independent of that capture.

```bash
python3 -IB tests/decision/protocol.py replay --run-id gh-50559339909-1 \
  --sha256 c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d \
  --out out/input/50559339909/review/evidence/decision
```

`evidence/decision/summary.json` and replay agree on all **368** cases.
There were 17 ordinary positive cases, 89 authority, 7 shape, 96 build
and 112 test refusals, 41 framing errors and 6 deliberately positive
host-boundary probes. The latter cover a hidden dependency, an omitted
active insertion, changed proof log, altered clean inputs, unused subject
and a repeated request. Each exposes a concrete operator duty.

The same archive's `evidence/controller.log` and
`evidence/trace/requests/*` separately show **20** Rust controller
invocations. I compared the challenges, echoes, pinned binding and ELF,
recorded file hashes, sent lengths, process results and typed identity
tables. All 40 raw identifiers were distinct. Eight positive decisions
were consumed. Eleven received explicit negative reasons. One more
returned numeric success and failed consumption after remeasurement.
The [Rust projection](../../tools/proven/src/checker/encode.rs) also checks
expected log bindings, clean revision identity, ordered trace keys and
canonical unused roles. Its [consumer](../../tools/proven/src/checker/mod.rs)
requires a fresh invocation and rechecks the trace, executable and deadline.

Local replay executed no downloaded program. This evidence depends on
the operator's authenticated capture, the checker pin, digest identity,
correct extraction and interning, sound verification, trusted compiler
and kernel, isolation, durable state, measured filesystem and external CI.
**AG05 still requires the [consumer controls](../../tests/decision/consumers.md)**
at the installed entrypoints. In each path, test a real positive, missing
or substituted checker, missing or replayed result and a restored positive.
Require evidence of the actual effect or its prevention.
