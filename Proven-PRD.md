# Proven

*Build fast. Prove correctness.*

**Product requirements document · Inventory Reservation API · Proof of concept 0.1**

Version 1.0 · 19 December 2026 · English edition of the original Proven PRD

This specification is for the product team and the coding agent. The design decisions draw on a source review. The first milestone covers compilation and execution. The [engineering backlog](Proven-Backlog.yaml) tracks the work.

## Contents

- [01 Recommendation and success criteria](#01-recommendation-and-success-criteria)
- [02 Problem](#02-problem)
- [03 Product vision and scope](#03-product-vision-and-scope)
- [04 Technical feasibility](#04-technical-feasibility)
- [05 Functional requirements](#05-functional-requirements)
- [06 Nonfunctional requirements](#06-nonfunctional-requirements)
- [07 Application author interface](#07-application-author-interface)
- [08 System architecture](#08-system-architecture)
- [09 Formal inventory specification](#09-formal-inventory-specification)
- [10 Trusted computing base and limits](#10-trusted-computing-base-and-limits)
- [11 Agent workflow and specification protection](#11-agent-workflow-and-specification-protection)
- [12 Repository layout](#12-repository-layout)
- [13 Milestones and sequence](#13-milestones-and-sequence)
- [14 Engineering backlog](#14-engineering-backlog)
- [15 Testing and verification strategy](#15-testing-and-verification-strategy)
- [16 Risks and mitigations](#16-risks-and-mitigations)
- [17 Definition of done](#17-definition-of-done)
- [18 Roadmap after the PoC](#18-roadmap-after-the-poc)
- [A Inventory API acceptance scenario](#a-inventory-api-acceptance-scenario)
- [B Sources and revisions for Rattle and AnTT](#b-sources-and-revisions-for-rattle-and-antt)
- [C Report contract and agent data](#c-report-contract-and-agent-data)

## 01 Recommendation and success criteria

Start with a native Rattle server. The first experiment must show that a minimal program checked by AnTT can handle two real TCP connections. The next must show that verification rejects a faulty reservation. Expand the API only after both experiments succeed, subject to the transport exception in [§08.1](#081-generator-module-organization-and-fallback).

Proven is a proposed open framework for building APIs. A coding agent can change the implementation while the product owner controls the meaning of the business rules. The demonstrator holds two products in memory. For every valid state and admissible input, it must account for the decision, the change in stock and the effect on the other product.

### What a successful demonstration looks like

| Step | Observable behavior | Required evidence |
| --- | --- | --- |
| 1. Run | A clean checkout serves four routes over local TCP. | Build log, versions and identity of the ELF under test. |
| 2. Reserve | Reserve 3 of 10 units. The remaining stock is 7. A request for 8 then leaves stock unchanged. | An HTTP test and separate state transition contracts, including the other product. |
| 3. Break | A deliberate fault returns success without reducing stock. | The verifier rejects the matching AnTT goal. A syntax error does not count. |
| 4. Extend | An agent adds a read operation with a query parameter. | A new contract and proof, tests, OpenAPI and a report from the same run. |

### Claims the evidence supports

Full success requires native transport and every P0 gate. The proof covers specific functions under stated assumptions. Tests cover the bytes exchanged with the client. The only permitted exception for partial success is a local process adapter in place of native transport. Failure to prove the inventory rules means the PoC fails.

**Local experiments only.** Rattle is an unmaintained, unaudited research release. Keep the server off public networks and never verify untrusted code. [R1, R7]

## 02 Problem

An agent can write an endpoint, validation, tests and OpenAPI in one change. All four can agree on the same misinterpretation and the tests may still pass. Common reservation errors include an incorrect stock boundary, applying a write twice and returning an HTTP response that disagrees with the stored state.

### The decisive case

Given stock `(10, 4)` and a request `(id=1, quantity=10)`, the only correct outcome is success with stock `(0, 4)`. The condition `quantity < available` would reject it. Rejecting every request would satisfy three weak requirements at once. Stock would never go negative, no reservation would exceed availability and every refusal would leave stock unchanged. The specification must also require success whenever the customer is entitled to it.

| Audience | Goal | Difficulty today |
| --- | --- | --- |
| Product owner | Approve the meaning of success, refusal and error. | A green CI run does not identify the theorem that was checked. |
| API developer | Add a route and typed data without synchronizing several representations by hand. | The parser, types, examples and OpenAPI can drift apart. |
| Agent | Get a precise, local goal to fix. | Compiler, AnTT and test messages have different meanings. |
| Verification reviewer | Trace a request to the claim, code and binary. | A helper proof can remain valid after the router stops calling the helper. |

### Product hypothesis

If an operation declaration generates the types and wiring and the business formula is evaluated independently, adding an endpoint should require only a declaration, a contract, a body, a proof and a domain test. The agent experiment in [§11.1](#111-independent-agent-trial) tests this hypothesis. Benchmarking against FastAPI is outside the PoC.

## 03 Product vision and scope

A single declaration describes the interface. An independent specification defines the expected behavior. The agent inspects unsatisfied goals and repairs the code and proofs. After a successful run the reviewer can trace the report back to the program that ran.

| Design choice | Rationale and consequences |
| --- | --- |
| Rattle and AnTT | Use ordinary `.rt` files for request handling, validation, dispatch, inventory and logic. Put definitions and proofs in `.antt` files. No translation to Lean is needed. |
| Static generation | One TOML declaration drives models, validators, calls and OpenAPI. Supporting tools run before compilation. |
| Compositional proof | First verify individual operations. Then verify calls in the typed dispatcher and preservation of the invariant. |
| Incremental verification | A local draft may have open goals. A candidate for acceptance needs full verification of the specified properties. |
| Open distribution | Apache-2.0 is the proposed license. Running the CLI and CI must be independent of any model-specific key or network service. |

### How to read the requirements

P0 is mandatory. P1 is optional once P0 passes. P2 describes future work. Tables F, N and O define the product criteria. Protocol details, properties V, tests T and tasks B expand on those requirements and inherit their priority. A marks an explicit assumption.

The PoC excludes production deployments, FastAPI parity, an ORM, TLS, custom cryptography, a distributed runtime, infrastructure verification, a frontend framework and a package registry. The report must explicitly state that the demonstrator lacks authentication and tenant isolation.

The limits, TOML format, command names, two products and starting quantities in this PRD are proposed design choices. Use them as the working baseline. Changes to P0 requirements follow [§11](#11-agent-workflow-and-specification-protection).

## 04 Technical feasibility

The source review as of 19 December 2026 covered code, documentation, build rules and examples. The checkouts were not run. The table separates source findings from experiments required on the target machine.

| Area | Source findings | Decision for Proven |
| --- | --- | --- |
| Networking and syscalls | `std::net` exports `TcpListener` and `TcpStream`. The implementation uses Linux calls including `socket`, `bind`, `listen`, `accept4` and `sendto`. [R3] | Avoid FFI. Check binding, timeouts, partial reads, writes and closing in M0. |
| I/O | Handling and releasing a socket require `#[unconfined]`. `AtMost` bounds the byte count. Delivery and contents are outside that contract. [R3, R4] | Separate the network loop from total functions. Check post-operation state over HTTP as well. |
| Library | Buffers, collections, error types and time are available. Some methods provide only safety guarantees. The review found no ready-made HTTP server or full JSON codec in `std`. [R2, R4] | Limit the protocol, use two state fields and keep the codec small. Unnecessary iterators and dynamic maps would require more lemmas. |
| Asynchrony | The language supports async and pinning. Totality for an async function covers one poll of a future. The standard Linux interface has gaps, including `io_uring`. [R2] | Use one sequential loop. Make no claims about network progress or concurrency. |
| Generation | There are no procedural macros, `build.rs`, package registry or `include_bytes!`. Declarative macros have clause restrictions. [R2, R5] | Run an external generator before Bazel. Use explicit sources and `include_str!` for a small JSON document. Check embedding during M0. |

Native transport is a reasonable starting point. The largest risks are the scope of library contracts and the cost of obtaining a final verdict for the entire program.

### 04.1 What Rattle checks

The compiler turns `requires` and `ensures` clauses into obligations on the program's MIR intermediate representation. AnTT checks proof terms. Clauses refer to mathematical models of parameters and results. Model `u32` as a natural number. [R2, R6]

| Mechanism | Architectural implication |
| --- | --- |
| `requires` | The caller must prove the premise. Runtime validation needs an explicit branch in Rattle. |
| `ensures` and `#[total]` | A postcondition holds on return. A total function must also terminate without panicking under the model assumptions. Resource exhaustion can still abort execution. |
| `#[unconfined]` | Permits I/O. Such a `main` receives no functional guarantee about the response the client sees. |
| Goals and tactics | `needs` records depend on the exact body. Editing it can change goal names. Use named clauses, case splits and `grind_qf`. A tactic timeout provides no counterexample. |
| Verdict | Evaluate the whole program that uses the function. A library may omit modules and `.dev` checks a fragment. The full Bazel target ties compilation to proofs. [R7, R8] |
| AnTT limits | Reduction control, argument inference, the cost of unfolding definitions, step limits and caching affect verification. Extract short lemmas and small functions. [R6, R9] |

#### What the application can claim

The verified backend describes how MIR relates to execution in an x86/Linux model for a program without foreign code. The source may still diverge from intent, and the compiler in use may contain bugs. P0 records the revision and the conditions for applying the backend proof. Repeating the entire backend proof is outside P0. [R7, R10]

Running `antt check` on an isolated mathematical model is insufficient for P0. The central proof must apply to the function present in the tested binary.

### 04.2 Lessons from FastAPI and h5i

#### FastAPI 0.168.3

In `routing.py`, `_populate_api_route_state` ties the path template to the operation, function and response fields. `get_dependant` and `analyze_param` use signatures. `solve_dependencies` can resolve dependencies before validation finishes for all fields. Returning a `Response` object skips the usual serialization steps. [F1–F3]

| Reference behavior | Decision for Proven |
| --- | --- |
| A type identifies the data source, parameters and documentation. | Specify `path`, `query` and `body` explicitly in one declaration. Avoid runtime introspection. |
| Dependencies and responses support dynamic extensions. | Pass state explicitly. Use a closed sum of outcomes. Keep sockets inaccessible to the handler. |
| The route registry drives documentation. | Generate OAS 3.1.0 and errors from the same model. Stop generation on an ID collision. Exclude the schema retrieval route from the operation list. [F4] |

#### h5i 0.5.8

`TransactionalKernel` separates deciding on a change from applying it. `obligations.rs` defines the obligation independently of the application's proof. Some paths in `check.rs` allow an unproved property to remain open. The route report has reconstruction limits. The trust document assumes that the correct kernel is called. [H1–H3]

A protected registry maps each operation to its required formula, types and state access mode. The agent may change the body and proof terms. Strict mode blocks a stateful operation with missing claims, an open required goal or a result from different inputs. [§C.1](#c1-starting-implementation-and-assessing-results) lists the `TEST_ONLY` exceptions.

h5i distinguishes faulty edits and extraction errors, among other cases, but a failed proof build may suffice for `Caught`. Proven also requires a matching goal and a witness to the violation. Reuse the instruction format and separation of specification and code. Leave out Rust extraction and the Lean pipeline. [H4, H5]

### 04.3 Related projects and dependency choices

Existing projects combine Rattle, HTTP and OpenAPI. This comparison covers the revisions in Appendix B. The review did not independently reproduce the authors' results.

| Project | Repository findings | Relevance to Proven |
| --- | --- | --- |
| Akashi [E1] | Hono-inspired API, routing, `post_json` and OpenAPI 3.1 export. Reported proofs include comparing the router with a linear scan and checking JSON syntax. Response descriptions are generic. | Closest routing reference. Direct branches are simpler for four routes. A business proof must also tie data to the decision. |
| Cascabel [E2] | Operation and field declarations, an OAS renderer, agent instructions, contract locks and action graph checks. Documentation distinguishes renderer totality from tests of JSON correctness. | Closest tooling reference. Compare diagnostics and proof structure. Proven aims for a small operation contract evaluated in CI. |
| Rattle Web by martinshane [E3] | Sequential TCP, a limited GET parser, a response function and separate socket handling. The server source listens on all interfaces. | A precedent for separating functions. Proven requires loopback, POST and state updates. |
| Rason [E4] | Experimental parser and serializer for structures. It ignores unknown fields by default, which conflicts with the demo profile. | Reconsider after the PoC, once decoder contracts and duplicate handling have been checked. |

#### Build and reuse decision

Use Rattle `std` directly and small Proven modules for P0. Defer runtime dependencies on the projects above. With four routes, checking an additional router and its error policy costs more than the expected benefit. If M0 exposes a blocker, review the source and license of a specific module and evaluate it against the same checks.

The hypothesis concerns the cost of adding a guarantee to a stateful API. The PoC does not establish a claim of market priority.

### 04.4 M0 experiment and stop conditions

**Reference environment.** Use an isolated x86-64-v3 Linux machine with AVX2. Plan for 12 cores, at least 32 GiB of RAM and 100 GB of workspace including tests. The upstream README estimates 4–6 hours for bootstrap with 12 cores and 32 GiB. For an ARM Mac, use a separate x86-64 host. [R1, R7]

**Pinning.** Check out the full repository with `antt/`, `rattle/`, `x86-model/` and symlinks. Use Bazelisk as `bazel`, Bazel 9.3.1, rustup, Rust `nightly-2026-08-15` from the AnTT tree, GCC, Bash ≥4.4 and GNU coreutils ≥8.31. Record versions and hashes of the image, dependencies and tools. Allow external networking only to fetch controlled dependencies. [R1, R11]

#### Upstream commands planned for M0

```bash
git clone https://github.com/anthropics/rattle.git upstream
git -C upstream checkout --detach 3237c1496bb7566637d2bacf51c67d8c984d4e56
cd upstream/rattle
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
echo hello | bazel run --define checked=off //tests/programs/cat
bazel test --define checked=off //tests/library/net:sockets_test \
  //tests/programs/linux/tcp:tcp_test
```

| Experiment | Pass condition and response to failure |
| --- | --- |
| M0a · Tools | Build `build/rattle` and get `hello` back from `cat`. Build a minimal external project following `tests/outside`. Stop compiler-dependent work if this fails. |
| M0b · Networking | Invoke both tests by name because they are marked `manual`. A minimal custom `.rt` program without FFI must handle two successive connections, a timeout and embedded text. Archive the verdict and transcript. |
| M0c · Proof | A custom total function over numbers passes the full build. A faulty edit causes a recognizable clause failure. If the failure cannot be identified, work on diagnostics before proceeding. |

Rule out loopback permissions and cache issues before concluding that the language is the limiting factor. See [§08.1](#081-generator-module-organization-and-fallback) for the fallback criteria.

## 05 Functional requirements

Every row has its own acceptance criterion. T identifiers refer to the tests in [§15](#15-testing-and-verification-strategy). All F requirements are P0. The only exception to F02 is the partial classification in [§17](#17-definition-of-done).

| ID | Requirement | Rationale | Measurable acceptance criterion |
| --- | --- | --- | --- |
| F01 | Declarations and generator | Keep types, routes and documentation consistent. | One manifest produces models, validators, dispatch, OAS and a contract map. Generating twice yields identical bytes. T02. |
| F02 | Native HTTP | Demonstrate real TCP in Rattle. | A checked server without FFI handles four routes and fragmented input. It listens only on loopback. T01, T04, T07. |
| F03 | GET and POST routing | Select a handler by method and path. | Every match resolves to the correct operation ID. Unknown paths return 404. Wrong methods return 405 with `Allow`. Reject collisions. T02, T04, T08. |
| F04 | Typed inputs | Satisfy the preconditions on every call. | Use path and body in the application and query in the extension task. Do not call the domain on input errors. V07–V08 and T03, T05, T13. |
| F05 | Codec and errors | Preserve the meaning of the data. | The [§05.3](#053-data-grammar-and-error-behavior) corpus distinguishes profile errors from range errors. All ordinary responses conform to the closed schema. T05, T06. |
| F06 | In-memory state | Provide the minimum needed to verify a stateful operation. | Two products in one process. Reads and refusals leave stock unchanged. Success writes once. Restart resets stock. T04, T09. |
| F07 | OpenAPI 3.1.0 | Provide a useful, consistent client contract. | Three application operations, 100% of required parameters, results and operation errors. File and HTTP bytes match. T06. |

Acceptance requires the entire criterion and the specified checks. A successful request alone cannot establish negative behavior or a formal proof.

### 05.1 Verification and tooling

| ID | P0 requirement | Rationale | Measurable acceptance criterion |
| --- | --- | --- | --- |
| F08 | Native contracts and proofs | Establish correctness over the full input domain. | Discharge V01–V10 in AnTT for native logic used in the checked program. Zero new axioms. T03, T10. |
| F09 | Route-to-contract binding | Prevent proofs of unused code from counting. | All four routes have entries naming their handlers and guarantee types. Swapping the call or validator blocks acceptance. T08. |
| F10 | Incremental and strict verification | Support iteration without false success. | Drafts show open goals. A required goal that is open, omitted, weakened or stale gives a nonzero exit in strict mode. T11. |
| F11 | Business rule mutation | Check that the proof addresses the right claim. | Reject M-EXACT with an identified goal and witness. Correctly classify the failure, syntax and unchanged-copy controls. T10. |
| F12 | Guarantees report | Connect the result to the code and binary. | JSON passes validation. Markdown has the same IDs and statuses. Failure reports include raw logs or links to them. T11. |
| F13 | CLI and diagnostics | Give humans and agents one interface. | The seven commands in [§07.1](#071-cli-and-exit-codes) include help, stable exit codes and positive and negative tests. T12. |
| F14 | Agent instructions and trial | Measure practical extensibility. | An independent agent completes [§11.1](#111-independent-agent-trial) within budget without changing the generator or trusted base. T13. |
| F15 | Blocking CI check | Enforce rules beyond the local CLI. | A passing baseline, rejection of every case in [§15.2](#152-ci-and-strict-mode-enforcement) and a reproducible run from a clean checkout. T01, T11, T14. |

These requirements apply to the entire example. A mathematical library alone cannot establish the connection to HTTP.

### 05.2 HTTP profile and demonstrator state

F02–F06 use one process, one state owner and one request per connection. Listen on `127.0.0.1` with default port `8080`. Tests may use a system-assigned port. Products `1` and `2` start with 10 and 4 units respectively. A reservation reduces stock until restart. The demo has no reservation ID, cancellation, expiry or deduplication.

| Method and path | `operationId` | Response and effect |
| --- | --- | --- |
| `GET /health` | `health` | 200 `{"ok":true}`. No inventory read. |
| `GET /inventory/{id}` | `get_inventory` | 200 `{"id":1,"available":10}`. Missing product 404. Invalid ID 422. |
| `POST /reservations` | `reserve` | For `{"id":1,"quantity":3}`, return 200 `{"id":1,"reserved":3,"available":7}`. Unknown product 404. Insufficient stock 409. |
| `GET /openapi.json` | `openapi` | 200 with the exact bytes of the OAS artifact. Include the route in the report and exclude it from the OAS operation list. |

#### Framing and decision order

1. Accept a subset of HTTP/1.1 with an ASCII origin-form target, CRLF and one nonempty `Host`. Limit the request line, headers and separator together to 8192 B and the body to 1024 B. Give receiving and sending separate 5 s budgets measured from the start of each phase. Set the remaining time before each read or write. Close the connection on premature EOF or timeout.
2. Oversized headers return 431. Invalid framing, duplicate `Content-Length`, `Transfer-Encoding`, `Expect`, folded headers and a nonempty GET body return 400. A POST without a length returns 411 and an oversized payload returns 413. Compare header names case-insensitively. Accept only decimal digits for the length after trimming spaces and tabs. Never allocate based on the client's declared size.
3. After validating the frame, match the path and then the method. A missing path returns 404. A wrong method returns 405 with `Allow`. POST requires `application/json` and permits `charset=utf-8`. Otherwise return 415. Next apply [§05.3](#053-data-grammar-and-error-behavior).
4. Send `Content-Type: application/json`, an accurate byte count in `Content-Length` and `Connection: close`. For HEAD omit both body and `Content-Length`. Ignore any frame after the first. Incomplete reception has no effect on state. [S1]

### 05.3 Data grammar and error behavior

Under `inventory-v1`, paths are case-sensitive. Do not normalize paths, accept trailing slashes or percent-decode. The missing segment in `/inventory/` gives 404. A single nonempty segment is an ID candidate. IDs and query values require ASCII digits without a plus sign or leading zeros. Disallowed percent encoding, an unknown or repeated parameter and an invalid input field give 422. An empty query without fields is allowed.

#### POST body

Accept an ASCII object with exactly two distinct keys, `"id"` and `"quantity"`, in either order. Accept JSON whitespace around tokens. Names cannot contain escape sequences. The profile lexer accepts only integer tokens with an optional minus sign and no redundant zeros. Reject a BOM, fractions, exponents, quoted numbers, `null`, arrays, nesting and any non-whitespace byte after the object. [S2]

| Condition after framing | HTTP | Code in `{"error":"…"}` |
| --- | --- | --- |
| Empty body, out-of-profile token, bad syntax or duplicate name | 400 | `invalid_json_profile` |
| Wrong set of fields, invalid path or query input | 422 | `invalid_input` |
| ID outside 1…65535 or quantity outside 1…1000000 | 422 | `invalid_input` |
| Valid ID with no corresponding product | 404 | `unknown_product` |
| Known ID with quantity above stock | 409 | `insufficient_stock` |

For POST, check the entire lexical profile first, then field membership and ranges, then domain rules. A very long syntactically valid numeric token within the body limit gives 422. The decoder flags overflow before multiplying, consumes the remaining digits and never wraps the value.

Other status codes are 400 `bad_request`, 404 `route_not_found`, 405 `method_not_allowed`, 411 `length_required`, 413 `body_too_large`, 415 `unsupported_media_type` and 431 `headers_too_large`. Rejection before the domain prevents a reservation call. Failure to write the response after commit does not undo the change. A repeated POST is a new request.

## 06 Nonfunctional requirements

| ID | P0 requirement | Rationale | Measurable acceptance criterion |
| --- | --- | --- | --- |
| N01 | Reproducibility | Remove dependencies on the author's private environment. | Two independent clean directories produce the same canonical IR, OAS, list of claims and decision. Record ELF hashes separately and explain differences. T01, T14. |
| N02 | Isolation | The toolchain is experimental. | No public port, external test traffic, real data, secrets or untrusted caches. Supply machine configuration evidence and a socket list. T07, T14. |
| N03 | Resource limits | One client must not hold the loop indefinitely. | Test the limits in [§05.2](#052-http-profile-and-demonstrator-state) at their boundaries. After an interruption or the 5 s deadline, the next health request responds within 2 s on an idle host. T07. |
| N04 | Operational stability | Check progress outside the model's guarantees. | Run 1000 sequential requests in one process session with zero discrepancies or restarts and no increase in open connections after the series. T09. |
| N05 | Auditability | Prevent reuse of stale results. | Every report identifies the revision, sources, configuration, tools, action results, hashes and logs. A change to any input invalidates the result. T11. |
| N06 | Agent portability | Keep the workflow model-independent. | The CLI and deterministic tests work without LLM keys. Provide instructions for two agent environments and an independent trial in at least one. T12, T13. |
| N07 | Open source | Enable reproduction and redistribution of the example. | Include LICENSE, dependency information and required notices, reproduction instructions and limitations. No undocumented binaries. T14. |

Record bootstrap time, full proof time, single-function recheck time and peak memory separately. There is no arbitrary requests-per-second (RPS) target. External deployment is outside the PoC.

## 07 Application author interface

The proposed `api.toml` describes all demonstrator operations. Names refer to declarations, built-in types or explicitly included symbols. The generator accepts data only.

```toml
format = 1
title = "Inventory Reservation API"
version = "0.1.0"
wire = "inventory-v1"
state = "Stock"
openapi = "/openapi.json"

[scalar]
Id = { base = "u32", min = 1, max = 65535 }
Quantity = { base = "u32", min = 1, max = 1000000 }
Units = { base = "u32", min = 0, max = 1000000 }

[model]
Health = { ok = "bool" }
Item = { id = "Id", available = "Units" }
Request = { id = "Id", quantity = "Quantity" }
Receipt = { id = "Id", reserved = "Quantity", available = "Units" }

[route.health]
get = "/health"
ok = "Health"
access = "none"

[route.get_inventory]
get = "/inventory/{id}"
path = { id = "Id" }
ok = "Item"
errors = { unknown_product = 404 }
access = "read"
contract = "Read"

[route.reserve]
post = "/reservations"
body = "Request"
ok = "Receipt"
errors = { unknown_product = 404, insufficient_stock = 409 }
access = "transition"
contract = "Reserve"
```

The section name under `route` determines the `operationId` and the function name in the application module. `ok` means 200. Built-in `health` is constant. Every access to state requires a contract choice. The operation ID binds the contract to the proof policy. Protocol errors, validation errors and the error response format are shared.

Changing the range of `Quantity` must update the validator, AnTT model and OAS in one run. This requires interface review. The balance rule is defined independently of the function body.

### 07.1 CLI and exit codes

The seven P0 commands below are requirements for a future tool. `proven` denotes the repository's local launcher. Every command accepts `--help` and `--json`. Run from the application root or specify `--app PATH` when invoking from the repository.

| Invocation | Result and restrictions |
| --- | --- |
| `proven check` | Check TOML, names, ranges and policy. Generate files in a fresh directory and run `.dev` diagnostics. Only this command accepts `--only PREFIX`. It gives no verdict. |
| `proven prove --strict` | Build the full checked program and inspect the graph and sources. Return the ELF, `runId` and proof result. Strict by default even if the flag is omitted. Other tests remain separate. |
| `proven dev` | Build locally and run the latest checked ELF matching the inputs. Print the port and digest. Refuse mismatches. No hot reload. |
| `proven test` | Run Rattle tests and an independent HTTP suite on the artifact from `prove`. Selecting `--suite ID` marks a diagnostic run as incomplete. |
| `proven mutate` | Require a passing baseline for this run, execute isolated trials and record the result of each edit. |
| `proven openapi` | Generate canonical `openapi.json` without starting the server. `--check` detects differences from the stored reference. |
| `proven report --strict` | Combine proofs, tests and mutations from the current run. Write JSON and Markdown even on rejection. Omitting `--strict` gives a working view. |

| Exit code | Meaning |
| --- | --- |
| 0 | This command succeeded. |
| 2 | Usage or manifest error. |
| 3 | Policy violation or stale data. |
| 4 | Open or rejected proof. |
| 5 | Failed test or mutation. |
| 6 | Tool failure, timeout or unrecognized diagnostic. |

Report all simultaneous errors. Use the first applicable code in the order `6, 3, 2, 4, 5`. In JSON mode stdout contains a single object, except for long-running `dev`, which emits one JSON event per line. Send logs to stderr. Scaffold by copying the example. Separate `new` and `build` commands remain P1.

### 07.2 Programming contract and OpenAPI

#### Function as seen by the author

The proposed signature illustrates generated output. The types and `specs` functions are part of the design. This example has not been compiled. Confirm final clause names and module paths on the pinned revision while preserving the formulas.

```rust
#[total]
pub fn reserve(s: Stock, r: Request) -> Outcome
    requires stock { specs.ValidStock s }
    requires input { specs.ValidRequest r }
    ensures decision { specs.Decision s r result }
    ensures balance { specs.Balance s r result }
    ensures reject   { specs.RejectSame s r result }
    ensures frame    { specs.Frame s r result }
    ensures valid    { specs.ValidNext result }
```

Proven generates the signature and clauses from approved bindings. The author supplies the body and proofs. The generator assembles the `.rt` file after checking the boundary of a single block under [§08.1](#081-generator-module-organization-and-fallback). Stateless sections use a built-in implementation or a function without `Stock`. A read receives state by value and returns no new state. Each error has a typed variant. Handlers cannot return raw HTTP.

#### OAS 3.1.0 generation rules

| Element | Criterion for independent comparison |
| --- | --- |
| Parameters and models | Required path parameters, query parameters as declared and required request body where applicable. Correct types, minima, maxima, all required fields and `additionalProperties: false`. |
| Results | Explicit 200, 404 and 409 responses as appropriate to the operation. Include 400, 422 and 431 on each operation and 411, 413 and 415 on POST. POST 400 permits both error codes. Describe routing and transport errors in the shared profile. |
| Extensions | `x-proven-contract-ids` contains stable IDs without the current verdict. `x-proven-wire-profile` describes lexical constraints, limits and pre-dispatch errors. |
| Serialization | UTF-8 without BOM, keys sorted lexicographically, no insignificant whitespace and a single trailing LF. Exclude timestamps and local paths. |

JSON Schema treats `1.0` as an integer value. A decoded object alone cannot reliably reveal token restrictions or duplicate keys. Separate byte-level tests are required. [S2, S3]

## 08 System architecture

Python 3.11+ tools use `tomllib`, invoke Bazel and assemble reports. M0 pins the patch release. After compilation a standalone Rattle program handles all native traffic. No Python process participates in the reservation decision.

### Preparing the program

1. The manifest parser checks a closed set of keys, builds a canonical intermediate representation (IR) and verifies its identity against the protected declaration.
2. The generator produces final Rattle and AnTT files, calls, a source map, clause bindings and OAS. It includes independent business definitions and proof files.
3. Bazel sees the assembled tree, executes proof actions and emits an ELF. The CLI associates a run ID with inputs, graph, results, tests and report.

### Processing a request

| Layer | Logical interface | Permitted effect |
| --- | --- | --- |
| `http` | Stream → complete frame or error | Socket, time and bounded buffers. No inventory access on a framing error. |
| `router` + `json` | Frame → operation and tokens | Identify method, segments and tokens. No state update. |
| `schema` | Tokens → candidate or profile error | Read numbers with error flags. Never wrap or truncate values. |
| `dispatch` | Candidate and S → result and S′ | Invoke the validator, check ranges and call the right handler after proving its preconditions. |
| `domain` | S and Request → Outcome | A pure, total decision without I/O, global state or external effects. |
| `runtime` | Result → process state and response bytes | One commit point for S′ on success. Write the response after that point. |

A read cannot commit state. A framing or decoding error creates no command. The typed dispatcher handles numeric model errors before calling `reserve`. Constant health and OAS responses need no domain instance.

### 08.1 Generator, module organization and fallback

**IR v1.** Sort operations by `operationId`. Each record contains method, literal or parameter segments, path/query/body models, response variants, access mode, function symbol, claim references and source location. Keep locations and paths in a separate map outside canonical IR semantics. P0 scalar types are bounded `u32` and `bool` for responses. Models are flat and acyclic.

Reject missing types or clauses, unknown keys, invalid ranges, reserved words, duplicate IDs, collisions after name normalization and inconsistent template parameters. Use ASCII symbols beginning with a letter, followed by letters, digits or underscores. Reject any overlapping paths for the same method. For different methods allow disjoint paths or identical templates with identical path definitions. TOML cannot contain arbitrary expressions or imports.

**Function body protection.** Allow one block with expressions, local bindings and branches. The lexer must account for literals and comments. Reject additional declarations, macros, attributes, imports, shadowing of reserved names and escapes from the block. After assembly verify that the header and surrounding context have not changed.

#### Framework size

`core`, `router`, `schema` and `json` are modules of one runtime library. `http` has a separate I/O boundary. In the PoC, `storage` is a process-private value. `openapi`, `proof` and `cli` share a single host package. `agent` comprises documentation and a trial scenario. This division limits the number of interfaces to verify.

#### Conditional transport fallback

If M0a and M0c pass but the minimal TCP program cannot get a verdict or fails to run, archive the minimal example, log and repeat attempt on a clean compatible host. Only a confirmed blocker permits a local intermediary process.

A Python adapter accepts TCP, frames one request and passes its original bytes to a long-lived Rattle process. The IPC frame has a big-endian `u32` length and data, up to 9216 B of input and 65536 B of response. Allow one active message. Reserve stderr for logs. The adapter returns framing errors including 431 and 413 before IPC. An incomplete frame or timeout closes the connection without a command. The worker rechecks framing and handles routing, JSON, state and the HTTP response. If the worker dies, close the session and end the demonstration without retrying. [R12]

Report `transport=bridge`, the reason for the blocker and status `PARTIAL` subject to [§17](#17-definition-of-done). No FFI, no per-request process and no transfer of domain logic out of Rattle.

## 09 Formal inventory specification

**Domain.** Let `M = 1,000,000`. State `S = (a, b)` has two `u32` fields modeled by natural numbers. The invariant `I(S)` says that both fields lie in the closed interval `[0, M]`. The fixed product identifiers form `K = {1, 2}`. Select a field `S[i]` only after proving `i ∈ K`. The concrete initial state is `S₀ = (10, 4)`.

**Reservation premises.** Require `I(S)` and `ValidRequest(i, q) ≡ 1 ≤ i ≤ 65535 ∧ 1 ≤ q ≤ M`. Membership in K and stock availability are decisions inside the operation. Making either a precondition would exclude required refusals from the proof.

### Complete transition relation

| Case | Domain outcome | Next state S′ |
| --- | --- | --- |
| `i ∉ K` | `UnknownProduct` | `S′ = S` |
| `i ∈ K ∧ q > S[i]` | `InsufficientStock` | `S′ = S` |
| `i ∈ K ∧ q ≤ S[i]` | `Reserved(i, q, left)` | `left = S′[i]` and `left + q = S[i]` in ℕ. The other field is unchanged. |

This order prevents access to a nonexistent field. Each condition implies its outcome and each outcome implies its condition. The relation is deterministic. `Outcome` contains the variant and next state. Invalid input lies outside this function's domain and has a separate proof in the dispatcher.

### Arithmetic details

Interpret the balance equality in ℕ. Subtraction truncated at zero could hide an excessive order. Subtract on the machine only after proving `q ≤ S[i]`. The result is at most M. Do not use wrapping or saturating operations, implicit narrowing or floating-point arithmetic in the domain.

### Reachability witnesses

From `S₀`, use `(1, 3)`, `(1, 10)`, `(2, 5)` and `(3, 1)` to cover partial depletion, exact depletion, insufficient stock and an unknown product. From `(0, M)` also check `(2, M)`. Include successful updates of both products.

### 09.1 Required AnTT claims

All V properties are P0. V01–V06 quantify over every state satisfying I and every admissible request. Acceptance requires the entire row as defined in the approved specification, binding to the correct program, strict checks and T03. Examples do not restrict the quantifiers.

| ID | Claim and owner | What it rules out |
| --- | --- | --- |
| V01 | `reserve.valid`. Every decision preserves `I(S′)`. | Negative stock and values above the domain limit. |
| V02 | `reserve.decision`. Success iff the ID is known and `q ≤ S[i]`. Each refusal corresponds exactly to its condition. | Overbooking, rejecting everything and mishandling equality. |
| V03 | `reserve.balance`. On success return the input `i`, `q` and `S′[i]`. Require `S′[i] + q = S[i]`. | An incorrect debit or a false receipt. |
| V04 | `reserve.reject`. Both refusals preserve all of S. | State changes on a domain error. |
| V05 | `reserve.frame`. For every `j ∈ K` distinct from `i`, `S′[j] = S[j]`. | Changing the other product. |
| V06 | Core operators. Domain subtraction and conversions cannot overflow. Domain functions are total. | An unsigned type or a panic hiding an error. |
| V07 | `validate`. Accept a numeric candidate iff its fields are complete and in range. Preserve the identity of both values. | Narrowing the domain or substituting a value after decoding. |
| V08 | `dispatch`. Every variant satisfies `Step`. A reserve command with valid fields implements [§09](#09-formal-inventory-specification). Invalid fields give `Invalid` and the same S. Every call site proves the preconditions. | Skipping validation or implementing a different command. |
| V09 | `get_inventory` and reads in `dispatch`. An out-of-range ID gives `Invalid`, an ID in K gives exact stock and any other ID gives `UnknownProduct`. Reads preserve S. | Reading the wrong item or writing via GET. |
| V10 | Initialization satisfies I. The shared `Step` relation from V08–V09 preserves I. A checked induction lemma carries I across any finite sequence of `Step` transitions. | Inferring a property of all histories from a single example. |

### 09.2 Binding a route to a proof

AnTT establishes behavior for a recognized command. The build, inspection of call bindings and a deliberate substitution test establish which function was actually called. Two functions can produce equivalent results while invoking different symbols.

| Boundary | Mechanism and measure |
| --- | --- |
| Bytes → operation | Use an independent suite of raw requests with expected operation IDs. Exercise fragmentation, changed methods and invalid fields. Functional status `TESTED`. |
| Candidate → Request | The candidate represents shape and the state of each field as missing, out of range or a concrete `u32`. V07 starts at this model. Tests still cover digit conversion and duplicate detection in raw bytes. |
| Request → action | The protected generated dispatch branch makes exactly one direct `reserve` call for the valid variant and none for `Invalid`. V08 uses V01–V07. |
| Action → process state | V10 covers model steps. Structural checks and process history tests cover single ownership and the sole assignment site in the loop. |
| State → response | V03 and V09 cover typed result fields. Check the status code, JSON and transmission behavior on the ELF under test. |

`Step` is one protected definition for reads, reservations and errors. The induction proof must be a checked dependency of the approved module. Removing it must break verification. In the agent profile `Step` also covers V11.

#### Binding procedure

1. A protected list defines `operationId → symbol → spec → clauses → V → access mode`. Approval covers dependencies and call patterns. Compare the sets in both directions.
2. Regenerate the dispatch module with the trusted generator. Compare bytes and call arguments with the template. Forbid additional write paths, dynamic callbacks and alternative registration. Text search alone is insufficient.
3. For T08 use instrumentation to count entries and a controlled function substitution to show the test is sensitive. Separately check real responses on the final uninstrumented ELF. Distinguish the two files in the report.
4. If a goal changes name, recover the clause binding from compiler output. A mismatch blocks `PROVED`. [R6]

### 09.3 Proof statuses and reporting

Evaluate a property at a specific scope. Each property has separate proof and test fields. Avoid a blanket “proved” label for an endpoint.

| `proofStatus` | Condition | Effect on a required claim |
| --- | --- | --- |
| `PROVED` | Approved claim bound to code, a current full verdict covering the module and complete provenance checks. | Satisfied under the listed assumptions. |
| `ASSUMED` | Explicit environmental premise outside the proof. Owner, scope and rationale are mandatory. | Cannot replace a V claim. |
| `UNVERIFIED` | Proof missing, scope covered only by tests or stale inputs. | Blocks acceptance if required. |
| `OPEN` | Identified unsolved obligation or rejected proof term. | Blocks acceptance. The claim may still be true. |
| `ERROR` | Tool interruption, limit, missing log or ambiguous failure attribution. | Blocks acceptance and requires infrastructure diagnostics. |

`testStatus` is one of `PASS`, `FAIL`, `NOT_RUN` or `ERROR`. In prose, `TESTED` means `UNVERIFIED` for the functional claim and `PASS` for its test. Record type and safety verdicts separately from functional correctness.

#### Draft record with no claimed result

```json
{
    "operationId": "reserve", "propertyId": "V03",
    "symbol": "inventory::reserve", "clause": "balance",
    "scope": "typed-transition", "required": true,
    "proofStatus": "UNVERIFIED", "testStatus": "NOT_RUN",
    "assumptions": ["A01", "A02", "A03", "A04", "A05"],
    "evidence": [], "reason": "not_run"
}
```

A group verdict does not supply a list of claims. Several IDs may refer to a shared action and the same clause. Each entry must explain the relationship. In particular V06 cites operator semantics, the dialect mode and the checked body. Appendix C defines the format.

## 10 Trusted computing base and limits

The trusted computing base (TCB) includes anything whose failure could invalidate the conclusion despite successful checking. The report must list these assumptions with owner, revision, scope and method of control.

| ID | Scope of trust | Risk mitigation |
| --- | --- | --- |
| A01 | Intent and model. A human accepts the definitions, types, interpretation of numbers and claims. | The domain reviewer approves the relation, counterexamples, witnesses and definition dependencies. |
| A02 | AnTT kernel, elaborator, integration, libraries and cache. Rattle also trusts the source-to-MIR frontend and logic definitions. | The toolchain owner pins versions and checks axioms, interfaces and clean inputs. |
| A03 | Build driver, compiler in use after bootstrap, Rust, musl, Bazel rules, host and artifact integrity. | The CI owner builds in isolation and records the action graph and identity of the ELF actually tested. |
| A04 | x86-64-v3 and Linux model. Assumptions include Linux 6.18-like kernel behavior, resources, descriptors 0–2, signals, absence of a debugger and no memory modification. | The operator records configuration. Entry checks do not replace the full upstream list. The sandbox must allow the required syscalls. |
| A05 | Proven generator, diagnostic interpretation, policy and attribution of results to operations. | The framework owner uses a protected reference, independent tests and substitution trials. |
| A06 | Integration. The loop performs successive model steps. Sockets, time and the client behave as assumed by tests. The bridge variant adds an adapter. | The operator tests boundaries and failures. Assumptions cannot extend the contract. |

Outside the claim are availability, avoidance of stack or memory exhaustion, execution time, durability after a crash, response delivery, concurrency and resistance to arbitrary hostile code. C FFI introduces axioms and limits the scope to MIR. Calling Rattle from foreign code requires a mode without proof. Both paths are excluded from P0. [R7, R9, R10]

## 11 Agent workflow and specification protection

Provide a short `AGENTS.md`, one portable `skills/proven-endpoint/` directory, Rattle and AnTT instructions from the pinned tree, a working inventory example, a troubleshooting guide and a glossary of V properties. The `SKILL.md` header contains `name` and `description`. Its body covers prerequisites, steps, tests and stop conditions. Load additional material on demand. [R11, H5, S4]

### From a task to the CI decision

1. **Understand the rule.** Record the domain, result, side effects, boundaries and one witness per decision. Read the active policy and allowed write scopes.
2. **Prepare the specification.** Propose an AnTT formula and operation mapping. Compare the result against the approved template where one exists. New semantics require the owner's decision.
3. **Build and prove.** Complete the declaration, body and proof terms. Run `check`. Copy goal names from that run. Decide whether to fix the implementation, a loop invariant or an auxiliary lemma.
4. **Check the change.** Run full `prove`, then tests, mutation and reporting. Repeat dependent steps whenever inputs change. Submit the diff, witnesses, limitations and gate results.
5. **Stop on conflict.** If an example contradicts an approved claim or the fix needs a new premise, report the ID, minimal witness and impact. Keep the rule intact during the repair.

Once the framework baseline is approved, an application agent may edit bodies, additional tests and ordinary proof files. After three repetitions of the same problem, reduce the case, state the missing fact and change strategy. Mark the task blocked until a conflict has an approved resolution.

### Who can change the meaning of a rule

Read the protected baseline from a trusted revision outside the agent's branch. It covers specifications and their imports, `lemmas/`, `proofs/Impls.antt` and the `Impls` subtree, types, ghost models, clauses, the route registry, generator, build rules, CI, test expectations and mutants. [R8]

Semantic changes require separate reviews by the domain owner and verification reviewer. CI must also compare additions, deletions, moves and the effective graph. A local `approved` entry in the agent's work cannot confer approval. Model instructions alone cannot enforce permissions.

### 11.1 Independent agent trial

For T13, start from a copy of the passing baseline. Add `GET /inventory/{id}/can-reserve?quantity=3`. With the initial state and ID 1, return 200 and `{"id":1,"can_reserve":true}`. For insufficient stock return 200 with `false`. An unknown product gives 404 and invalid input gives 422. The operation must leave state unchanged. Append the following to the manifest in [§07](#07-application-author-interface).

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

**V11 applies only to the extension.** For a known ID the result contains the same ID and `can_reserve ⇔ q ≤ S[i]`. An unknown ID gives exactly `UnknownProduct`. In every case `S′ = S`. Query quantities follow the POST `Quantity` rules.

#### Trial protocol

- A separate, preapproved extension policy contains the new route, a separate OAS reference and the expected claim type. Give the agent the description and template. It creates the declaration, a matching definition, body, proof and tests. The protected contract invokes the expected predicate. If the agent introduces its own predicate, a checked equivalence is also required.
- Do not edit the shared runtime, generator, policy or CI. Allow no human intervention after the start. Use one attempt on a warmed environment with at most 30 `check`/`prove` iterations and 120 minutes of agent time, excluding CI queue time. Record the model, harness, iteration count, diff and log. An environment failure cannot count as success.
- Require five routes in the report, four OAS operations, V01–V11, trials with quantity equal to and greater than stock, missing and repeated parameters, 404, reads before and after POST and preservation of both items by the new operation. Reproduce from a clean checkout. The baseline example keeps four routes.

Document how Codex and Claude Code use the same material. Another harness may simply read the file. MCP stays outside the PoC dependencies.

## 12 Repository layout

The following is the target logical layout. Keep Proven separate from the complete pinned checkout of Rattle. The build must leave upstream sources unchanged.

| Path | Contents and change ownership |
| --- | --- |
| `README.md`, `AGENTS.md`, `LICENSE`, `NOTICE` | Installation, limitations, workflow and distribution terms. Project owner. |
| `toolchain/` | Version lock, machine profile, bootstrap script and resource measurements. CI owner. |
| `MODULE.bazel`, `.bazelversion`, `.bazelrc` | Depend on `rattle` through `local_path_override` pointing to the `upstream/rattle` subdirectory. Verified set of options. |
| `runtime/` | Rattle library with core, http, router, json and schema modules and its own src, specs, proofs and tests. |
| `examples/inventory/` | `api.toml`, domain, definitions, function bodies, proofs and tests. `bodies/` contains only bodies for assembly into final files. |
| `policy/` | Property sets, assumptions, required types and clauses, allowed edit templates and hashes. Trusted version outside the PR. |
| `tools/proven/` | Launcher, IR parser, generator, OAS, Bazel orchestration, diagnostics, mutations and reports. |
| `tests/` | Independent oracle, reference examples, raw HTTP tests, negative scenarios and separate extension trial. |
| `skills/proven-endpoint/`, `docs/` | Agent instructions, proof example and report interpretation. |
| `ci/`, `.github/workflows/` | Protected checks, isolated execution and archiving results. |
| `out/` | Excluded from Git. Generated tree, report and artifacts organized by `runId`. |

### Tree presented to Bazel

Prepare a separate module directory with `runtime/` and `app/`. In `app/` place `BUILD.bazel`, `src/main.rt`, generated and domain modules, `src/openapi.json`, `specs/Lib.antt` and `proofs/Lib.antt`. Use labels `//runtime:runtime` and `//app:inventory`. Add explicit `rattle_test` targets `//runtime:runtime_test` and `//app:inventory_test`. Resolve dependency paths relative to this module. [R8, R11]

## 13 Milestones and sequence

The planning budget is in engineering person-days for someone familiar with systems programming and formal verification. It does not measure agent productivity. Re-estimate the remaining work after M1 using observed proof, repair and build times.

| Stage | Work and dependencies | Exit criterion | Effort |
| --- | --- | --- | --- |
| M0 | Environment, upstream tests, TCP experiment and simple proof. B01–B03. | Reproducible build record and a native/bridge/stop decision. | 1–3 days |
| M1 | Reservation model and first mutation before developer tooling. B04–B06. | V01–V06, V09 for reads and the basis for V10. The proof rejects a faulty update. | 3–7 days |
| M2 | Manifest, generation, typed validation and dispatch. B07–B09. | Deterministic files, V07–V10 and a full verdict for a small program using dispatch. | 3–6 days |
| M3 | HTTP, codec, embedded OAS and actual state. B10–B12. | Integration scenarios pass on the final ELF. | 4–8 days |
| M4 | CLI, CI checks, mutations and reports. B13–B15. | Negative trials produce the expected rejections and artifacts agree. | 3–6 days |
| M5 | Instructions, independent extension and acceptance. B16–B18. | A supported verdict of FULL, PARTIAL or FAIL. | 2–5 days |

The initial estimate of 16–35 person-days assumes sequential work, no compiler repairs and no P1 options. Budget machine time for bootstrap and clean repetition separately. Handwritten AnTT lemmas are the largest uncertainty.

After M0, work on transport constraints and the model may proceed in parallel. Establish contract shapes in M1 before final generation. Until M4, direct Bazel commands and minimal checks suffice. The final report must reassess the M3 release after any code change.

## 14 Engineering backlog

All B tasks are P0. Dependencies list the minimum technical predecessors. Accept milestones according to [§13](#13-milestones-and-sequence). The goal column links each task to its requirements and rationale. The completion criterion identifies the artifact to review.

### Foundations

| ID | After | Goal and requirements | Completion criterion |
| --- | --- | --- | --- |
| B01 | — | Pin tool versions and set up isolation. N01, N02. | The lock file, host details, and script reproduce M0a in an empty directory. Save the build log and compiler digest. |
| B02 | B01 | Determine whether TCP works. F02, N03. | M0b records the results of both upstream tests and the project's own TCP trial. If blocked, document whether all bridge criteria in [§08.1](#081-generator-module-organization-and-fallback) are met. |
| B03 | B01 | Identify proof diagnostics. F08, F10. | M0c provides raw logs for the correct and faulty versions, the action graph, and examples of an identified proof goal and a tool failure. |
| B04 | B03 | Freeze the domain transition relation. F06, F08. | Approve the signatures and relation in [§09](#09-formal-inventory-specification). Provide examples of every decision and an independent reference model. |
| B05 | B04 | Prove reservation and lookup correctness. F08. | A test program calls both handlers, includes proofs of V01–V06 and the parts of V09–V10 required for M1, and handles q = available stock. |
| B06 | B05 | Test whether the claim catches an incorrect update. F11. | In an isolated copy, M-EXACT violates the designated proof obligation. The unchanged baseline passes full verification again. |
| B07 | B04 | Build the IR parser and source map. F01, F03. | Two runs of the generator produce identical output. Each invalid declaration in T02 yields a stable error code and source location. |
| B08 | B05, B07 | Generate models and input handling. F04, F05. | The types, clauses, and validators compile. V07 establishes range checks, completeness, and preservation of values. |
| B09 | B06, B08 | Assemble typed dispatch. F08, F09. | Complete V08 and all of V09–V10. Checks reject a swapped branch. A test program using the dispatcher receives a verdict. |

### 14.1 End-to-end workflow

| ID | After | Goal and requirements | Completion criterion |
| --- | --- | --- | --- |
| B10 | B02, B07 | Read the request frame and match the route. F02, F03, N03. | Use the transport selected in M0. Tests for limits, split buffers, timeouts, 404, and 405 pass. Errors never reach the domain logic. |
| B11 | B09, B10 | Connect the codec to process state. F04, F05, F06, N04. | Responses are typed and the T05 corpus passes. T09 confirms that state histories match the reference model, including the last unit and behavior after a restart. |
| B12 | B07, B11 | Generate and embed the OAS document. F07. | Independently validate the structure and operation templates, verify byte-for-byte equality, and detect discrepancies. |
| B13 | B03, B12 | Deliver the CLI and report format. F10, F12, F13, N05. | Provide seven commands with exit-code tests, valid JSON and Markdown, source maps, and a matching ELF digest. |
| B14 | B06, B13 | Integrate mutations into the CLI. F09, F11. | T08 and T10 distinguish incorrect semantics, an invalid edit, a tool failure, a missing binding, and a surviving mutant. |
| B15 | B14 | Enforce the policy in CI. F15, N02, N05. | A trusted runner rejects every case in T11, records failures, and refuses replayed results. |
| B16 | B13 | Prepare agent resources. F14, N06. | Provide a skill, AGENTS.md, instructions for two tools, a working example, and a short guide to fixing a real AnTT error. |
| B17 | B15, B16 | Run the independent trial. F14. | Run T13 on the baseline and the extension, with no hidden changes to framework code. Record the budget and outcome. |
| B18 | B17 | Reproduce the PoC and classify the outcome. F15, N01, N07. | Complete T14 and provide the full acceptance package, notices, and decision under [§17](#17-definition-of-done). Report any unmet requirements explicitly as FAIL. |

Keep blocked tasks open. Attach a reproducible command, the input and the actual error, and identify all affected tasks. A description of a planned solution is insufficient.

## 15 Testing and verification strategy

Every T suite is P0. Prepare expected responses, the reference model and boundary vectors independently of the generator. Use separate sources and review. Do not import endpoint implementation logic.

| ID | Suite | Pass condition |
| --- | --- | --- |
| T01 | Clean environment | M0a and M0c pass. M0b confirms TCP support or documents the exception for the partial outcome. |
| T02 | Generator | Two runs in different directories produce identical artifacts. Include a separate negative example for each rejection in [§08.1](#081-generator-module-organization-and-fallback). Reordering declarations leaves the semantic IR and OAS unchanged. |
| T03 | Contracts | Obtain a full verdict for V01–V10 and verify the witnesses from [§09](#09-formal-inventory-specification). Checks reject a contradictory precondition, removal of V10, and omission of a clause. |
| T04 | User journey | Run the sequence in [§A](#a-inventory-api-acceptance-scenario) over real TCP and check the status codes. Each rejection leaves both products unchanged. |
| T05 | Input corpus | Each vector in [§A.1](#a1-boundary-corpus-and-operation-history) produces the expected code and body. Out-of-profile input never invokes the domain logic or terminates the server. |
| T06 | OpenAPI | Use a pinned OAS 3.1 validator. Independently check the operation list, examples, and response schemas. Compare the bytes. A manual OAS edit must cause an error. |
| T07 | Network behavior | Split the headers and body of a short valid POST at every possible position. Test limits, timeouts, truncated streams, and 2 frames on a single connection. Reset state between write attempts. |
| T08 | Route binding | The instrumented build records 1 call for a valid POST, including domain responses 404/409, and 0 calls for invalid input. Run the negative tests in [§15.1](#151-mutations-and-sensitivity-of-the-checks). |
| T09 | State history | Send 1000 requests to one instance as specified in [§A.1](#a1-boundary-corpus-and-operation-history). Compare each step with the oracle. Test two clients competing for the last unit and verify that a restart resets state. |

Run raw TCP tests on a loopback interface controlled by the tester. Local results give no evidence of support for public internet traffic.

### 15.1 Mutations and sensitivity of the checks

| ID | Suite | Pass condition |
| --- | --- | --- |
| T10 | M-EXACT and controls | The baseline passes. Make exactly one intended change. Confirm rejection of V03 and identify the goal. No control case may count as detection of a domain error. |
| T11 | Resilience of acceptance gates | Each case in [§15.2](#152-ci-and-strict-mode-enforcement) returns a nonzero exit code and a report with the expected reason. An error with no identified cause does not satisfy the test. |
| T12 | CLI | Check `--help` for all seven commands, validate JSON, include one test per exit code, and compare fields in the text and JSON views. |
| T13 | Extension task | Retain the work logs, stay within budget, and meet every condition in [§11.1](#111-independent-agent-trial). |
| T14 | Independent acceptance | Reproduce the result in a second clean checkout using the instructions. Check N01, N02, and N07. Replay the agent's changes without another model call. |

#### M-EXACT mandatory logic mutation

In an isolated copy, edit one success branch for ID 1. Replace `available - quantity` with `available`. Leave the branch structure, success variant, specification and proofs unchanged. For `(10, 4)` and `(1, 3)` the correct next state is `(7, 4)`. The mutant gives `10 + 3 ≠ 10`. Derive the witness from the independent model. Never run the unchecked program.

`KILLED` requires a valid edit, successful parsing and type checking of the source and AnTT rejection of the `balance` postcondition. Confirm the phase and goal using diagnostics from the M0c version. If removal of the arithmetic goal causes only a proof record shape error, classify the edit as `INVALID` and redesign the mutation point. An alternative that preserves the operation is `available - 0`.

A mutant that passes all checks is `SURVIVED` and blocks CI. A faulty edit or bad syntax is `INVALID`. A timeout, missing tool or ambiguous attribution is `ERROR`. The unchanged copy must pass. M-BIND changes the target symbol and must fail the independent binding check. M-GUARD skips the zero check and must fail policy or V07–V08. Report both separately from M-EXACT.

### 15.2 CI and strict mode enforcement

For a PR, check policy, generation freshness, full verdict, tests and mutations. A demo release also requires T13 and T14. The protected CI controller reads rules from the trusted baseline. Make the status check mandatory before merging. An untrusted contribution from a public fork may receive static review. Do not run its scripts or the verifier before a trust review.

#### Required sequence

1. Verify policy, inputs and revisions before executing code. Prepare a fresh snapshot that remains immutable during the build. Generate files and compare the IR, OAS, policy and binding map.
2. In the execution module run `bazel build --define checked=off //app:inventory`. Archive `aquery` with arguments, including parameter file contents, and the execution log. Check `RattleVerdict`, `RattlePublish` and the identity of the final ELF. Run explicit test targets and the HTTP client against this ELF. [R8, S5]
3. Run mutations on separate copies in a controlled test mode. A mutant branch must never overwrite baseline evidence. Recheck inputs and produce the report at the end, even after an earlier failure.

| Negative T11 case | Expected response |
| --- | --- |
| Remove V03 or V10, weaken `ensures`, strengthen `requires`, change an intermediate definition or access mode. | Policy rejects with 3 before accepting proofs. |
| Add an axiom, FFI, `proved=False`, `--unproved`, omit a module or test, use `checked=take` or a code-only or partial result. | Reject with 3. Account for exclusions in the pinned upstream library against the baseline graph. |
| Handwrite dispatch, switch ELF, change revision, swap the report or include an entry from another `runId`. | Reject with 3. A previous success cannot fill a gap. |
| Leave a goal unresolved, let a mutant survive or encounter a tool timeout. | Return 4, 5 and 6 respectively. Each blocks acceptance. |

`checked=off` disables retrieval of precomputed upstream proofs. A planned action graph alone cannot establish execution. The `.verdict.axioms` file may be absent when there are no axioms. Its absence alone proves nothing. [R8]

## 16 Risks and mitigations

These qualitative ratings precede M0. The owner updates each after measurement and closes the risk with evidence. H means high decision impact and M means medium impact.

| Risk | Rating and signal | Response and owner |
| --- | --- | --- |
| Dependency on an unmaintained preview | H · Bootstrap or proofs cannot be reproduced. | The toolchain owner pins the full tree and archives the environment and reproducer. Further acceptance requires a passing M0a. |
| Model diverges from intent | H · An implementation that refuses every request passes verification. | The domain reviewer checks equivalences, boundaries, reachability, both products and the balance mutation. |
| Proof detached from execution | H · Wrong symbol or a different ELF. | The CI owner checks the trusted generator, M-BIND, graph, hashes and tests on the binary from the verdict. |
| Weak library contracts or AnTT limits | H · More goals remain open. | The verification engineer simplifies types and extracts lemmas and small functions. Changes to claims go back for review. |
| Broken or stale cache | H · The result depends on build order. | Use fresh directories, an immutable snapshot, no sharing with untrusted runners and a clean T14 repeat. |
| Incorrect HTTP or JSON interpretation | H · Identical fields lead to different decisions. | The runtime owner uses a byte corpus, independent expectations, limits, boundary tests and connection closing. |
| High iteration cost | M · The agent exceeds the trial budget. | Separate bootstrap from fast checks, measure time per goal and shorten the local cycle. Keep the criteria fixed during the trial. |
| Lost response after a write | M · The client cannot tell whether a reservation succeeded. | Specify the absence of rollback and deduplication, read state after failure and prohibit transparent retries. |
| Little benefit over existing projects | H · A new endpoint requires runtime changes. | The product owner evaluates T13, effort and report quality. On failure, consider developing tooling for an existing stack. |

## 17 Definition of done

Base the product verdict on artifacts. Compiler success is one gate. These criteria apply to a demo release, beyond a single development iteration.

| ID | Gate | Evidence required for acceptance |
| --- | --- | --- |
| G1 | Environment | T01, T14, revisions, host profile, reproducible instructions, and a comparison of two independent runs. |
| G2 | API and state | T02, T04–T07, T09. Four routes and three OAS operations. Real TCP, responses that match the contract, and state histories for two products. |
| G3 | Proofs | T03 and T08. All of V01–V10, a current verdict for the final program, no new axioms, an explicit list of A01–A06, and separate routing and byte-level tests. |
| G4 | Defect detection | T10 and T11. M-EXACT has status KILLED for the correct goal. The appropriate checks detect M-BIND and M-GUARD at their respective layers. |
| G5 | Developer experience | T12 and T13. The agent independently adds an operation that satisfies the expected V11 claim. Retain the results for both the baseline and the extension. |
| G6 | Handoff readiness | Account for all F and N requirements. Provide consistent JSON and Markdown, logs, a list of limitations, the license, and materials for reproducing the results. |

### Classification rule

**FULL** — All gates G1–G6 pass in the native variant. The transport runs in Rattle. FULL covers only the scope of the PoC. It does not establish a proof of the entire HTTP stack.

**PARTIAL** — The only permitted exception is native TCP under [§08.1](#081-generator-module-organization-and-fallback), covering M0b, F02, and the relevant parts of G1–G2 and G6. The adapter and verified worker must satisfy all remaining requirements and pass the same HTTP corpus. This outcome does not satisfy the native release gate.

**FAIL** — Any other unmet requirement, ambiguous result, lost binding, missing proof, blocked agent trial, or failure to reproduce the result. The report must identify the earliest blocker and give the minimal steps to retry.

The project status before running the trials is `NOT_RUN`. This PRD defines criteria for a future evaluation.

## 18 Roadmap after the PoC

P1 can start after mandatory work passes if budget remains. P2 requires a separate decision after the demonstration. Each option has a deliberately narrow purpose and acceptance threshold.

| ID | Priority and option | Purpose | Minimum acceptance criterion |
| --- | --- | --- | --- |
| O01 | P1 · `new` and `build` | Shorten project setup. | A scaffold with one proven operation passes strict mode in a clean directory. Build follows the same path as prove. |
| O02 | P1 · `/docs` | Make manual review easier. | Local interactive documentation works without a CDN, runs 3 operations, and shows their proof IDs. |
| O03 | P1 · Additional mutants | Measure coverage of the business rules. | V02 rejects replacing ≤ with <, and V05 rejects changing the other product. Each has a separate witness. |
| O04 | P2 · Dependency injection (DI), modules, and middleware | Make it easier to compose applications. | Test two modules and reject a dependency cycle. Prove that a rejected request neither calls the next handler nor triggers an update. |
| O05 | P2 · Authentication and isolation | Control access across tenants. | For 2 tenants, prove that each tenant's operations preserve the other's state and cannot read it. Include negative tests and an explicit identity assumption. |
| O06 | P2 · Persistence | Handle restarts and retries. | Provide one DB adapter, demonstrate conformance to the model, and test failures before and after commit. Two calls with the same key deduct stock once. |
| O07 | P2 · Async and tasks | Support concurrency. | Provide a serialization or linearizability model. Test cancellation and a race between 100 clients for the last unit. |
| O08 | P2 · MCP | Give agents standard access to results. | Two independent clients read goals and reports. Exclude policy changes, arbitrary shell access, and any required network service. [S4] |
| O09 | P2 · Streams and extensions | Explore WebSockets and module lifecycles. | Provide one typed channel and an extension that declares its effects. Reject an illegal state transition. |
| O10 | P2 · Stronger HTTP proof | Reduce reliance on assumptions A05–A06. | For one POST under a restricted profile, prove that the input bytes match the numeric model and the response matches the result. |

## A Inventory API acceptance scenario

T04 is a normative example from the client's perspective. Open a new connection to the same process for every step until the explicit restart. After each write or error the controller also reads products 1 and 2. Response JSON field order is arbitrary except for the OAS document, which is compared byte for byte.

| Step | Call | Expected result | Stock |
| --- | --- | --- | --- |
| 01 | `GET /health` | 200, `ok = true` | `(10, 4)` |
| 02 | `GET /inventory/1` | 200, `id = 1, available = 10` | `(10, 4)` |
| 03 | `POST (1, 3)` | 200, `id = 1, reserved = 3, available = 7` | `(7, 4)` |
| 04 | `POST (1, 8)` | 409, `insufficient_stock` | `(7, 4)` |
| 05 | `POST (3, 1)` | 404, `unknown_product` | `(7, 4)` |
| 06 | `POST (2, 0)` | 422, `invalid_input` | `(7, 4)` |
| 07 | `POST (2, 4)` | 200, `id = 2, reserved = 4, available = 0` | `(7, 0)` |
| 08 | `POST (2, 1)` | 409, `insufficient_stock` | `(7, 0)` |
| 09 | `POST (1, 7)` | 200, `id = 1, reserved = 7, available = 0` | `(0, 0)` |
| 10 | `GET /openapi.json` | 200, digest identical to the CLI output | `(0, 0)` |
| 11 | Restart, `GET /inventory/2` | 200, `id = 2, available = 4` | `(10, 4)` |

### Example exchange for step 03

```http
POST /reservations HTTP/1.1
Host: 127.0.0.1:8080
Content-Type: application/json
Content-Length: 21
Connection: close

{"id":1,"quantity":3}
```

On the wire, header lines end with CRLF. There is no extra LF after the closing brace of the body. The response has status 200 and exactly three fields, `{"id":1,"reserved":3,"available":7}`. In step 04 the only response field is `{"error":"insufficient_stock"}`.

### A.1 Boundary corpus and operation history

Each row defines a family of separate vectors. Unless stated otherwise, POST tests use valid remaining fields, a fresh S₀ and the correct `Content-Length`. Check domain boundaries without TCP as well.

| Input | Expected behavior |
| --- | --- |
| GET ID `0, 1, 2, 3, 65535, 65536` | Respectively `422, 200, 200, 404, 404, 422`. The segments `01`, `-1` and `abc` also give 422. |
| Quantity for ID 1 in order `-1, 0, 1, 9, 10, 11, 1000000, 1000001` | Respectively `422, 422, 200, 200, 200, 409, 409, 422`. A token of 100 nines gives 422. An unknown product with `q = 0` gives 422. |
| Lexical profile | Replacing a number with any of `1.0`, `1e0`, `01`, `+1`, `"1"`, `null`, `true`, `[]`, `{}` gives 400. So do a BOM, duplicate, unclosed object, escaped key or additional document. |
| Shape | Empty object, one missing field or an extra numeric field → 422. Reversed order and whitespace in a valid request → 200. |
| Protocol | Missing `Host`, two `Content-Length` headers or `Transfer-Encoding` → 400. `GET /health?x=1` → 422. Missing POST length → 411. `text/plain` → 415. `GET /reservations` → 405 with `Allow: POST`. `GET /missing` → 404. |
| Frame boundaries | A valid 8192 B header section and a valid 1024 B body padded with whitespace pass. One extra byte gives 431 and 413 respectively. An incomplete body or a timeout leaves state unchanged. |

#### Deterministic T09 test

Repeat this ten-request sequence 100 times in one process. In order, issue GET for product 1, POST `(1, 1)`, GET 1, GET 2, POST `(2, 1)`, GET 2, POST `(1, 0)`, POST `(3, 1)`, GET 1 and GET 2. Expect exactly 14 successful writes and final stock `(0, 0)`. The oracle compares every response. Final reads of both fields confirm state after refusals.

In a separate session leave one unit of product 1 and send two simultaneous POST requests for `(1, 1)`. Require one 200 and one 409 in either order. This tests the sequential state owner and establishes no general concurrency guarantee.

## B Sources and revisions for Rattle and AnTT

The code links refer to specific commits. R, F, H, E and S are source identifiers in this appendix. The original PRD records a static review on 19 December 2026. Runtime verification belongs to M0.

**anthropics/rattle · Initial release · 17 December 2026**

`3237c1496bb7566637d2bacf51c67d8c984d4e56`

| Ref | Primary sources | Review scope |
| --- | --- | --- |
| R1 | [Repository](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/README.md), [Rattle build](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md), [Bazel](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/.bazelversion), [Rust](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/rust-toolchain.toml) | Release status, platform, bootstrap effort, dependencies and mode without proofs. |
| R2 | [Guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md), [reference](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/REFERENCE.md) | Value models, clauses, arithmetic safety, async and language limitations. |
| R3 | [Net exports](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/std/src/net.rt), [TCP](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/third_party/rust/std/src/net/tcp.rt), [socket](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/third_party/rust/std/src/net/socket.rt), [Allows](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/std/specs/Allows.antt) | Interface availability and mapping to Linux calls. |
| R4 | [Standard library](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/std/README.md), [Streams](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/std/specs/System/Io/Streams.antt#L73-L78), [BUILD](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/std/BUILD.bazel) | Scope of I/O contracts and modules omitted from `std`. |
| R5 | [Macros](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/MACROS.md) | Limitations on generating clauses and parameters. |
| R6 | [Goals and names](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/proving/derivation/README.md), [max code](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/programs/separate/a/src/lib.rt), [specification](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/programs/separate/a/specs/Lib.antt), [proof](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/programs/separate/a/proofs/Lib.antt) | Binding a signature to AnTT, the `needs` record and branch goals. |
| R7 | [Threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md), [details](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL_DETAILS.md) | Known limitations, cache, FFI, misleading contracts, trusted frontend and program boundaries. |
| R8 | [rules.bzl](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/rules.bzl#L235-L252), [proofs.bzl](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/proofs.bzl#L177-L292), [checked.bzl](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/checked.bzl) | Verdict, conditional axiom list, Impls and precomputed results. |
| R9 | [AnTT](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/README.md), [AnTT instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills/antt/SKILL.md) | Trust in the kernel, checking modes, elaboration and tactics. |
| R10 | [Backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md), [process model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/x86-model/x86-user/docs/CLAIM.md) | Relationship between MIR and execution, and conditions of applicability. |
| R11 | [External module](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/outside/MODULE.bazel), [BUILD](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/outside/BUILD.bazel), [Rattle instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills/rattle/SKILL.md) | Bazel integration, iteration and diagnostics. |
| R12 | [Sockets](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/library/net/sockets.rt), [TCP](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/programs/linux/tcp/src/main.rt), [test definitions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/defs.bzl#L117-L155), [cat](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/programs/cat/src/main.rt) | Network tests invoked by name and the worker stream pattern. |

### B.1 FastAPI and h5i sources

**fastapi/fastapi · 0.168.3 · 19 December 2026**

`48f3584d8bf2326e26b5ccd4fc26156a49e6937b`

| Ref | Code and documentation | Observation used in the PRD |
| --- | --- | --- |
| F1 | [Version](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/__init__.py#L3), [routing.py](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/routing.py#L1054-L1166) | Establishing operation state, types and parameters. |
| F2 | [get_dependant](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/dependencies/utils.py#L389-L455), [analyze_param](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/dependencies/utils.py#L512-L604), [solve_dependencies](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/dependencies/utils.py#L742-L899), [body](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/docs/en/docs/tutorial/body.md) | Declarative data, dependencies and execution order. |
| F3 | [Serialization](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/routing.py#L336-L376), [response handling](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/routing.py#L768-L803) | Typed paths and directly returned responses. |
| F4 | [OAS generator](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/openapi/utils.py#L279-L303), [422 errors](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/openapi/utils.py#L509-L528), [metadata routes](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/applications.py#L1113-L1180), [UI](https://github.com/fastapi/fastapi/blob/48f3584d8bf2326e26b5ccd4fc26156a49e6937b/fastapi/openapi/docs.py#L79-L100) | IDs, validation responses, caching, self-description and external UI assets. |

**nocompiler-dev/h5i · 0.5.8 · 15 December 2026**

`2b2e80cb14f5464f45bd417587c446a156b3e5d7`

| Ref | Code and documentation | Observation used in the PRD |
| --- | --- | --- |
| H1 | [Version](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/Cargo.toml#L49), [TransactionalKernel](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-core/src/lib.rs#L157-L176), [MemoryEngine](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-core/src/lib.rs#L366-L399) | Separation of decisions, effects and storage. |
| H2 | [Obligations](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-cli/src/obligations.rs#L1-L51), [check](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-cli/src/check.rs#L142-L230) | Checking statement content, supplied proofs and open obligations. |
| H3 | [Trust boundaries](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/docs/design/design-app-trust.md#L203-L225), [reporting](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-cli/src/guarantees.rs#L1012-L1044), [report model](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-report/src/guarantees.rs) | Limits of route binding and how to assess result freshness. |
| H4 | [evaluate](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/crates/h5i-app-cli/src/mutate.rs#L1118-L1202), [calculator manifest](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/examples/app/calculator/h5i-app.toml) | Mutant isolation and distinguishing edit, build and proof failures. |
| H5 | [Main instructions](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/skills/h5i/SKILL.md), [application instructions](https://github.com/nocompiler-dev/h5i/blob/2b2e80cb14f5464f45bd417587c446a156b3e5d7/skills/h5i/references/app.md) | Organization of agent resources and workflow order. |

FastAPI and h5i serve as design references. The demonstrator does not install them as dependencies.

### B.2 Ecosystem and standards

E references document technical precedents. When reproducing results, compare dependency versions and project assumptions. Do not attribute other projects' proof results or benchmark figures to Proven.

| Ref | Project and revision | Materials reviewed |
| --- | --- | --- |
| E1 | Akashi · `c94457ca` | [Proof scope](https://github.com/relationalproof/akashi/blob/c94457ca89470519dfb9d8f991cbd3742c0e071f/README.md#L167-L194), [registration](https://github.com/relationalproof/akashi/blob/c94457ca89470519dfb9d8f991cbd3742c0e071f/src/app.rt), [field validation](https://github.com/relationalproof/akashi/blob/c94457ca89470519dfb9d8f991cbd3742c0e071f/src/validation.rt), [OpenAPI](https://github.com/relationalproof/akashi/blob/c94457ca89470519dfb9d8f991cbd3742c0e071f/src/openapi.rt). |
| E2 | Cascabel · `5e426d4e` | [Overview](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/README.md), [API declarations](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/api/src/openapi.rt), [proof coverage](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/api/PROOF-STATUS.md), [agent tooling](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/tools/agent/README.md), [diagnostics](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/tools/agent/agentkit/diag.py), [dependency checks](https://github.com/jsl/cascabel/blob/5e426d4eddfb11b19c374d11f1dd702d7febbe5f/tools/evidence/README.md). |
| E3 | Rattle Web · `6cf53873` | [Project scope](https://github.com/martinshane/rattle-web/blob/6cf5387323f33023e39e22fdf1840e65432a4c88/README.md), [parser](https://github.com/martinshane/rattle-web/blob/6cf5387323f33023e39e22fdf1840e65432a4c88/http/src/lib.rt), [server loop](https://github.com/martinshane/rattle-web/blob/6cf5387323f33023e39e22fdf1840e65432a4c88/site/src/main.rt), [transport](https://github.com/martinshane/rattle-web/blob/6cf5387323f33023e39e22fdf1840e65432a4c88/site/src/transport.rt). |
| E4 | Rason · `6011c2d0` | [Typed decoding](https://github.com/relationalproof/rason/blob/6011c2d048e94601fbf9a837e4e72b5ed61cbb5b/README.md), [conformance and proof scope](https://github.com/relationalproof/rason/blob/6011c2d048e94601fbf9a837e4e72b5ed61cbb5b/CONFORMANCE.md). |

#### Specifications and tool documentation

| Ref | Source | Use |
| --- | --- | --- |
| S1 | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html) | HTTP semantics and framing. The chosen profile restricts permitted messages and excludes chunked encoding. |
| S2 | [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html), [JSON Schema numbers](https://json-schema.org/understanding-json-schema/reference/numeric) | Effect of token forms and duplicate names on the decoder. |
| S3 | [OpenAPI 3.1.0](https://spec.openapis.org/oas/v3.1.0.html) | Operation model, response codes, parameters and schemas. |
| S4 | [Agent Skills](https://agentskills.io/specification), [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) | Portable instructions and a potential tool interface. |
| S5 | [Bazel aquery](https://bazel.build/query/aquery) | Reading and analyzing the configured action graph. |

When changing the Rattle revision, repeat M0 and check the diagnostic format, action names, standard library exceptions and scope of the backend theorem. An upgrade requires a new comparison baseline and renewed project verification.

## C Report contract and agent data

Version 1 uses `out/<runId>/` for `report.json`, `report.md`, `bindings.json`, `openapi.json`, `inputs.json`, `diagnostics.jsonl` and relative links to action files, logs, tests and mutants. Both views come from one validated object. B13 must define a JSON Schema 2020-12 schema with closed enumerations and required fields.

| Group | Required data |
| --- | --- |
| `run` | `schemaVersion`, `runId`, `commit`, `profile`, `transport`, `target`, `toolchain`, timings, status and reason. Versions of Rattle, AnTT, Bazel, generator and image. |
| `inputs` | Path → SHA-256 map for sources, specification imports, proofs, generator, policy, locks, settings, tests and generated files. Digest of the canonical map. |
| `build` | Actions actually executed, axiom declarations, exclusions, labels, process exit status and SHA-256 for the verdict and executed ELF. Represent a file missing after failure as `null` with a reason. |
| `operations` | ID, method, template, symbol, call sites, access mode, model reference, V list, assumptions A and test identifiers. |
| `properties` | Fields from [§09.3](#093-proof-statuses-and-reporting), source of the formula, hash of the clause and dependencies, action ID, proof file or automatic proof marker. A proof may be shared. |
| `checks` | T results, mutations with goal, diff and witness, required-set comparison, G1–G6 status, assumptions and limitations. |
| `diagnostics` | `phase`, `code`, `severity`, `operationId`, `propertyId`, `goal`, `sourceSpan`, `generatedSpan`, `facts`, `message`, `logRef` and `suggestedAction`. Unknown location fields are `null`. |

**Freshness.** The controller assigns `runId` and records hashes before and after the build. Tests and reports require that ID through `--run-id` or `PROVEN_RUN_ID`. Reject conflicting values, mixed results and links outside the artifact directory. Give the extension trial and the second checkout separate runs linked in the parent acceptance record.

### C.1 Starting implementation and assessing results

#### Minimum binding matrix

| Operation | Profile and required claims | Binding checks |
| --- | --- | --- |
| `health` | `TEST_ONLY` for HTTP content. No state read. | Constant response, T04, T05, T07. |
| `get_inventory` | `READ`. V08 for variant selection, V09 and V10 for reads and preservation of I. | ID boundaries and reads of both products, T04, T05, T09. |
| `reserve` | `TRANSITION`. V01–V08 and V10. | T04, T05, T08, T09, T10. Call code from the trusted template. |
| `openapi` | `TEST_ONLY` for HTTP content. No state read. | Compare the entire body with the artifact in T06. |
| `can_reserve` | T13 only. `READ`. V08 and V10 extended with the new variant, plus V11. | Query tests and reads before and after a write. |

Only the two technical routes listed above permit `TEST_ONLY`. The shared type and memory verdict still applies. Map each operation to its applicable A01–A06 premises. V entries refer only to assumptions relevant to their proofs.

#### First assignment for an implementation agent

> Start with B01–B03 under [§04.4](#044-m0-experiment-and-stop-conditions). Reproduce the pinned toolchain first. Record versions, network test results and the actual diagnostics for a rejected clause. Before developing the generator, check that a proof of the smallest stateful operation can be tied to a program. Then work through B04–B18 in dependency order. If blocked, record the minimal case and continue independent tasks. Preserve the domain rules even when a check fails.

#### Distinguishing verdicts

`report --strict` assesses the current verification profile. Once B15 is in place, PRs require T01–T12. Release acceptance requires T13 and T14 as well. In the bridge profile, worker verification can pass while an assessment requiring native transport returns 3. Only the release protocol after T13 and T14 may award `FULL`.
