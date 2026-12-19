# Proven PoC scope addition · ready-to-use SDK

The owner requested a ready-built compiler and an easy first run with
`proven new`, `proven dev` and `proven build` on 19 December 2026.
This adds mandatory delivery criteria to the demonstration. It promotes
O01 from [PRD §18](../Proven-PRD.md) and [the backlog](../Proven-Backlog.yaml).
The original inputs retain their hashes. All original P0 criteria and
the four-route example, independent trial and clean replay still apply.
O02 and O03 remain optional. On 19 December 2026 the owner explicitly
required a Rust CLI. This supersedes the Python CLI implementation choice
in the PRD host-tooling section. The remaining verification and runtime
requirements still apply.

## First use

After one documented SDK installation on supported Linux x86-64-v3 with
AVX2, a new user should be able to run the following in a fresh directory.

```bash
proven new my-api
cd my-api
proven dev
```

In another terminal, try a documented request. Stop the server, then run
the following from the project directory.

```bash
proven build
```

The build prints the path and SHA-256 of the runnable application. The
quickstart must show a working request and how to launch that file.

## Acceptance additions

| ID | Required behavior | Evidence from the release candidate |
| --- | --- | --- |
| SDK01 | Deliver a versioned downloadable SDK with the prebuilt Rattle compiler from the accepted bootstrap, CLI, runtime, libraries, dependencies, template and license notices. Document platform requirements and installation. Avoid manual setup of the compiler, Python environment, Bazel or other build tools. | Record archive and compiler digests, source revision, bootstrap provenance, dependency versions, notices and integrity checks. Reject a substituted compiler. |
| SDK02 | `proven new NAME` creates an editable standalone starter with at least one operation that passes strict verification. Keep existing files safe on a name collision. | Exercise creation in a clean directory, strict verification, tests, a working request, and refusal to overwrite existing work. |
| SDK03 | `proven dev` works immediately after creation, builds and launches the matching checked ELF on loopback, and displays the address and digest. | Record launch and live identity, response, shutdown, an edit and a second run. Refuse stale or mismatched artifacts. |
| SDK04 | `proven build` follows the same full verification and publication path as strict prove. Support help, JSON, diagnostics and the existing exit-code rules for both added commands. | Match the distributed application bytes to the verdict and publication evidence. Refuse a broken proof without publishing a new application. Run the output on a compatible clean host without the SDK. |
| SDK05 | Rehearse the public quickstart from the actual archive as a new user without a source checkout, a populated user cache, a model key or a compiler bootstrap. | Record the clean environment, commands, logs, first-run and repeat timings, artifact hashes and HTTP transcript. Keep these records separate from T14 source reproduction. |
| SDK06 | Deliver a native Rust `proven` CLI implementing all nine commands. Users need neither a Rust toolchain nor a separately installed Python interpreter. | Build the CLI from pinned Rust sources and a committed Cargo.lock. Record its digest and exercise all commands, help, JSON and error paths through the installed binary. Inspect process launches to exclude a Rust wrapper delegating CLI implementation to Python. |

These are delivery requirements, currently **pending**. Track them alongside
the original matrix and release checks. Record the original PRD outcome
separately. The expanded public demo requires the original native FULL
outcome, SDK01–SDK06, [G7, including the AnTT proof](#g7-framework-generality),
[G8, agent safety and autonomy](POC-AGENT-SCOPE.md) and
[G9, specification integrity and developer trust](POC-TRUST-SCOPE.md).

## Rust CLI boundary

Implement command parsing, workflow control, diagnostics and presentation
in Rust for `new`, `build`, `dev`, `check`, `prove`, `test`, `mutate`,
`openapi` and `report`. Preserve the existing strict verification, freshness,
evidence and failure semantics. Include the Rust sources and lockfiles in
the protected inputs. Python remains permitted for separate host utilities,
bootstrap scripts and independent test oracles. Bundle any helper dependencies
needed by the installed SDK. Keep native transport and business logic in
Rattle and proofs in AnTT. The built application runs independently of the SDK.

## G7 Framework generality

**Mandatory, pending.** On 19 December 2026 the owner requested a
general-purpose web framework and a formal generality proof alongside
the independent application experiment. Inventory is a consumer of the
public API. Its types, initial data, rules, success and error cases, and
specific claims belong to the example and its protected acceptance files.
The framework must work with those files absent. No application names,
special cases or fixed list of demo operations in the shared runtime,
generator, verification rules, CLI or SDK engine.

### Public application interface

Authors supply their own routes, input and response schemas, validators,
errors, state type, initial state, operations, contracts, invariants and
proofs in the project directory. Separate the shared trusted policy from
each project's reviewed definitions. Starting a new application must never
grant permission to change an existing application's guarantees.

Keep the original inventory wire profile and negative tests intact. Provide
a separate versioned general application profile supporting strings, input
and output booleans, i32, i64, u32, u64, enums, optional fields, lists
and nested objects. Document bounds, numeric conversions, Unicode,
missing versus null, duplicates, nesting and collection limits. Exercise
each through generation, typed validation, serialization, OpenAPI and
positive and negative requests. Keep raw HTTP and JSON behavior TESTED.

### Required AnTT theorem

Quantify over every finite, well-formed application declaration in the
published profile, arbitrary state and outcome types, initial state,
invariant, independent per-operation specification and conforming handler
family. Define well-formedness constructively from the public grammar,
types, unambiguous routing, references and access rules. It must not depend
on the application's name, a successful generator run, or the conclusion
to be proved. Include an empty route set, singleton and arbitrary finite
extension in the formal model.

| Claim | Required result |
| --- | --- |
| U01 · Construction | For each such declaration construct a typed dispatch plan. Every declared operation has exactly one matching binding and every binding comes from the declaration. No missing or extra operations. |
| U02 · Selection and validation | For every modeled method, segment sequence and typed field candidate, selection agrees with an independent route specification. Valid values reach the designated handler unchanged. A missing route, method mismatch or invalid candidate makes no domain call and leaves state unchanged. |
| U03 · Composition | Assuming separately checked local handler contracts and initial invariant, dispatch refines the selected contract. Reads and rejections preserve state. A successful transition applies its specified next state once. Prove invariant preservation for every finite command history by induction. |
| U04 · Extension | For an admissible fresh route over the same state and invariant, prove coverage of the new operation and preservation of existing matched operations for unchanged inputs and handlers. Account for new matches and changes in method availability on previously unmatched requests. |

Prove these statements in native AnTT using reusable definitions. The
assumptions may describe local validator and handler obligations. Discharge
them for each concrete application. Never assume dispatcher correctness,
the desired invariant after dispatch, or equality of actual and expected
plans. Include constructive instances with unrelated state, command and
result types to expose vacuous premises.

Bind the theorem to the implementation. Each generated application must
carry a checked instance connecting its protected declaration, concrete
plan, executable Rattle dispatcher and domain functions to U01–U04 as
applicable. Require these dependencies in full-program verification.
Independently compare the declaration, generated bindings, direct call
arguments, executed proof actions, verdict, publication and running ELF.
Treat the Rust generator, parsing boundary and evidence machinery as
trusted wherever their correctness remains outside AnTT. State this
boundary in both report views.

Remove the shared theorem dependency, omit a route, substitute a handler,
alter a validated value and attempt an unauthorized write in separate
negative controls. Require specific rejections at the appropriate layer
and a passing unchanged control. Archive actual goals, witnesses, logs
and digests. A standalone mathematical model, finite examples or a
passing test suite cannot close the proof requirement.

### Independent application experiment

1. Ship a minimal Hello World starter and the original Inventory example.
   Keep the original T13 inventory extension and T14 replay unchanged.
2. Freeze the SDK, install it in a clean environment without the inventory
   sources, and give a fresh agent only the public SDK, documentation and
   a voting API brief. Start from `proven new voting-api`. Supply no voting
   implementation or proof solution.
3. Require poll creation, lookup, vote submission and results with
   application-defined models and errors. A valid vote increments exactly
   one option by one, leaves every other count unchanged and preserves
   the declared bounds. Rejections preserve state. Check these application
   obligations and the shared theorem instance.
4. Require strict verification, tests, OpenAPI and execution of the
   published binary. Replay the project cleanly without another model call.
   Archive the agent transcript, application diff, SDK hashes before and
   after, theorem dependencies and linked runs. Any required framework
   edit fails this trial. Ship Voting as the third example after the trial.

G7 passes only when the public interface, reusable proof, executable
bindings, negative controls and independent application experiment all
pass. This is generality within the declared language and machine model.
It makes no claim that every conceivable web application is expressible.
