# Verified checker controller

This module launches the [Rattle decision program](../../../../acceptance/README.md)
and consumes its private protocol. CLI, MCP, CI and release paths use
the same operator-side interface. A request never selects the checker,
the trust roots, the permission map or the required tests. All public
input records are for construction by trusted host code. None accepts
deserialization from an application or request.

The [AnTT postcondition](../../../../acceptance/specs/Lib.antt) begins at
the decoded packet. Rust authentication, projection and invocation are
trusted, tested integration. A successful controller unit test cannot
establish an application proof or demonstrate enforcement by every client.

## Initialize outside the application

1. Authenticate the operator, SDK, checker build receipt, source closure,
   exact dependencies, policy and release trust roots independently.
   Audit the actual action graph, records, logs, verdict and publication
   under the [build procedure](../action/README.md). Preserve the full
   binding JSON and its independently authenticated SHA-256. Never
   calculate the expected digest from an offered file at this call site.
2. Install the exact ELF at a direct absolute path on an immutable
   filesystem. Use an ordinary executable without setuid, setgid,
   group-write or other-write permission. Provision a separate,
   operator-owned private state directory with mode 0700 and a direct
   absolute path. Initially it must be empty. Use the same durable state
   for all processes and restarts in this trust domain. Protect it
   against deletion, rollback, aliasing and candidate access.
3. Call `CheckerPin::from_binding(executable, authenticated_digest, bytes)`.
   It checks the binding digest, the pinned target and source roles,
   presence of successful executed actions, the absence of declared
   axioms and equality of the verdict, published and archived payloads.
   Its expected action set is the warm build of
   `//acceptance:acceptance` with the audited library. The checker pin is
   the digest of that complete binding. The operator separately verifies
   upstream exclusions, the command grammar and the authentication chain.
4. Call `Controller::open(pin, private_state, timeout)`. Use a finite
   duration appropriate to the isolated worker. The process deadline
   and the subsequent deadline to consume the result each use this
   duration. Initialization checks the actual x86-64 ELF and its digest.
   Initialize the empty store before accepting concurrent requests.
   Linux must provide `/proc/self/fd` and `/dev/urandom`.

## Construct independent inputs

Use [model.rs](model.rs) and the [v1 protocol](../../../../acceptance/README.md).
`Digest::parse` accepts a complete lower-case SHA-256. Use `Digest::of`
on canonical bytes. `Label::new` preserves an exact public identity.
Keep secrets, host paths and arbitrary source or log text out of labels.
Use stable symbolic IDs or digests of authenticated canonical records.
Check duplicates before building a map. Canonicalize aliases and reject
unresolved references, escaping paths and conflicting rights before
invoking this module.

| View | Independent operator source |
| --- | --- |
| `Authority.baseline` | Frozen project and approved overlay, complete dependency closure, protected insertion records, access classes and project-specific check keys |
| `Authority.grant` | Current policy and trust roots for the grant, including `controller.checker_identity()` |
| `Authority.action`, `rights`, `stage` | Exact approved caller, canonical command including parameters, primary object, ordered effects and phase |
| `live`, `reviewed`, `active`, `isolated` | Current snapshot, independently reviewed snapshot, external revocation check and whether the machine satisfies the selected review |
| `Proposal` | Operator measurement of the actual request, all effective accesses and changes, resulting private snapshot and current protected world |
| `TrustedEvidence` | Independently authenticated parent seal and proof references, plus approved subject bindings, complete test roles and production transcript as applicable |
| `Observations` | Actual independently extracted build and test receipts for this run |

A command digest covers the exact operation, inputs, caller context,
targets and options. Distinguish the primary object from the remaining
read and write objects. Slot zero is reserved and never names a real
object. A missing class is denied. Read-only display alone may lack a
prior execution review. An approved declaration slot authorizes only
the exact permitted additive overlay. Authenticate that overlay,
including each old meaning and each insertion, independently.

Derive the trusted graph from the protected source and imports,
including actual formulas, dependencies, resolved symbols, direct
arguments, source identities and effects. Compare it to the observed
graph, retaining exact order. The first occurrence of a protected key
sets its numeric order. A single shared typed interner assigns object
IDs first in canonical map order and reuses equal complete values
throughout all views. The observed object table must have exactly the
same identities. A payload digest has the same type in all observed
roles. Action and payload digests have separate types.

`ProofInputs.logs` and `Links.traces` contain **role-specific record
digests**. Bind each to its key, source graph, applicable stage, role,
subject, status, scope, execution, raw logs and any linked evidence.
Several distinct records may reference one raw log. Authenticate the
production transcript independently too. For a structural role require
an executed production dependency check. An authenticated failed row
still needs its actual negative status. Preserve complete diagnostics
and causes, including missing observations, separately.

Use `Subjects::Standalone` for the independent strict profile,
`Subjects::B15` for strict B15, and `Subjects::Release` for both release
profiles. Standalone requires its own nonempty protected check vector.
The adapter supplies canonical primary fillers for inapplicable roles.
Both clean builds use the frozen canonical inputs and revisions, with
independent run and ELF identities. Exclude ephemeral checkout paths
from canonical inputs. Validate instrumented changes, trial conditions,
reproduction comparisons, SDKs and aggregate child evidence before
supplying their identities. The controller checks the precise ordered
trace keys and subjects defined by v1. The Rattle decision compares
the submitted claims, effects, checks and executable identities.

## Require the result at the point of use

For a single action the trusted operator follows this sequence.

```rust
use proven::checker::{Controller, Failure, Invocation, Receipt};

fn gate<'a>(
    operator: &Controller,
    frozen: &Invocation<'_>,
    remeasure: impl FnOnce() -> Result<Invocation<'a>, Failure>,
) -> Result<Receipt, Failure> {
    let pending = operator.check(frozen)?;
    let fresh = remeasure()?;
    pending.consume(&fresh)
}
```

The operator chooses the exact stage for the current call site.
Refresh every external grant, review, snapshot and observation before
consumption. Keep the private snapshot locked from measurement through
the action. A dropped or expired `Pending` cannot be used. A returned
receipt is evidence for the completed decision. Never reload it as
permission, reuse it for another action or infer acceptance from the
process exit alone. Require stage 1 before launching any candidate,
generator, script or verifier. A source-only generation grant has a
distinct scope from the subsequent complete snapshot.

| Stage | Permitted claim |
| --- | --- |
| `Authorize` | Execute one reviewed action within its exact rights |
| `Display` | Read-only diagnostics, with no arbitrary execution |
| `Prove` | Current full proof and verified publication |
| `Strict` | Current proof plus complete selected project checks |
| `NativeRelease` | Original release including independent extension and reproduction |
| `PublicRelease` | Expanded release including the SDK, agent and trust requirements |

All errors prevent use. `Kind::Refused` is an explicit negative Rattle
decision with a reason. Other kinds describe host validation, missing
or untrusted evidence, malformed inputs, transport, checker identity,
storage, timeout or freshness failures. Keep all causes for diagnostic
and exit priority handling in the caller.

## Evidence and assumptions

A fresh external nonce and request ID are allocated with exclusive
persistent reservations in `ids/`. They are never derived from transient
interning order. The private evidence directory is
`requests/<decimal request ID>/`. The process gets an empty environment,
an empty private working directory, no arguments and private standard
channels. It executes through its measured file descriptor. The operator
closes other inherited descriptors and provides external filesystem,
network, process and resource isolation. Only an external grant demands
all of it. The review of an installed SDK also accepts a machine with a
network and then sends the same `isolated` value. The pinned program has no
descendants. The operator must trust the kernel, compiler,
digest identity, filesystem, adapter measurements, external review, CI
and evidence authentication as described in G8.

| File | Meaning |
| --- | --- |
| `session.json` | Version, IDs, selected stage, measured deadline, time and authenticated checker identity |
| `invocation.json` | Complete typed views in canonical field order |
| `identities.json` | Ordered full identity table and type for every token |
| `stdin`, `stdout`, `stderr` | Exact private wire input and bounded process captures |
| `process.json` | Sent byte count, timing, exit or signal and any transport failure |
| `final.json` | Final disposition, challenge, error if present and available artifact hashes |

The input limit is 16,777,216 bytes including LF. Capture limits are 64
bytes for stdout and 4,096 for stderr, with one additional byte retained
to show overflow. Any stderr prevents success. Preparation failures can
produce partial traces. The in-memory receipt binds the final record
digest. Missing or altered evidence invalidates a pending use. Preserve
the receipt, all traces and the upstream evidence under the external
authenticated run manifest. Disk files alone confer no authority.

## Tests

From the repository root in the isolated developer harness run the
following checks. The local process probes use ordinary test utilities
and never substitute for the verified checker.

```bash
out/input/rust/dev cargo test --offline --locked --lib checker:: -- --test-threads=2
out/input/rust/dev cargo clippy --offline --locked --lib --tests -- -D warnings
```

Run the live engineering test from `tools/proven/` only on the approved
isolated x86-64-v3 worker with the authenticated build and an empty
operator-owned trace directory. Save the raw Cargo log, trace tree and
pin evidence. This test passes synthetic records through the actual
checker. It tests controller integration separately from real application
acceptance, CLI, MCP and CI enforcement.

```bash
PROVEN_CHECKER_ELF="${CHECKER_ABSOLUTE_ELF:?}" \
PROVEN_CHECKER_BINDING="${CHECKER_BINDING_JSON:?}" \
PROVEN_CHECKER_BINDING_SHA256="${AUTHENTICATED_BINDING_SHA256:?}" \
PROVEN_CHECKER_TRACE="${PRIVATE_TRACE_DIRECTORY:?}" \
cargo test --offline --locked --lib checker::tests::verified_controller \
  -- --ignored --exact --nocapture
```
