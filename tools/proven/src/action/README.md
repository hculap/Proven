# Rattle action audit

This Rust module checks evidence from the pinned Bazel 9.3.1 build of a single
ordinary Rattle binary. It inspects retained build evidence without running
the compiler. Keep trust review, source immutability, tool and library
authentication, final mutation decisions, publication permissions and launch
checks in the controller. Never accept a planned graph as a proof.

## Integration

1. After policy approval, use the protected Bazel startup and analysis arguments
   recorded in [archive.rs](archive.rs). Pass the original jsonproto bytes and a
   canonical label such as `//pkg:crate` to `Plan::parse`. The crate uses the
   checked-in [stdlib](../../../../toolchain/stdlib.json) and
   [dependency](../../../../toolchain/edges.json) pins at compile time. The
   supported dependency is the pinned standard library. Adding another crate
   requires extending the checked edges, argument grammar and projection checks.
2. Run `plan.sources(workspace)` before the build. Save the returned relative
   SHA-256 map as `sources.json`. Retain the graph and `plan.program()` for
   review of source membership, proof module arguments and executable edges.
   `plan.actions()` includes the upstream graph. `plan.binary()` is relative
   to the execution root.
3. Build with fresh command and process records, BEP events and JSON execution
   log. Preserve the raw files named by `LOGS`, `analysis.exit`, the verdict
   bytes as `program.verdict` and the published bytes as `program`. Keep the
   raw source snapshot immutable. The output cache tree must be declared for
   every required theorem and verdict. `checked=off` disables the upstream
   shortcut. Each mandatory program action still has to execute.
4. Call `audit(workspace, bundle, target, compiler_sha256, None)`. For archived
   evidence use `Some((worker_workspace, worker_bundle))` with independently
   known original absolute paths. The returned `Binding` exposes
   `invocation`, `execution`, `sources`, `logs` and `archived_sha256`.
   Its serialized fields are flat for operator comparison. The lower-level
   `plan.execution(log, &sources, compiler_sha256)` only checks spawn records.
5. Call `binding.execution.verify_library(logic, sources, products, theorems)`
   using authenticated projections from the cold library build. These are
   references to the decoded `logic.json`, `logic-sources.json`,
   `proof-products.json` and `theorems.json`, in that order. The first two
   use `BTreeMap<String, Projection>`, the others use `Digests`. Verify
   provenance, the full proof dependency graph and compiler identity separately.
6. Seal the raw bundle, binding, controller identity and all run inputs outside
   the application. On reuse, repeat the audit and use
   `binding.verify_seal(binding_path, trusted_binding_sha256)` to check the
   recorded receipt. This needs an externally authenticated digest. Separate
   checks must connect the application contract, generated dispatch and
   actual running process to the build. An audit failure cannot be interpreted
   as a semantic mutation kill.

## Failed builds

Call `audit_failure(root, bundle, &expected, original)` for a failed warm
build in an isolated mutation workspace. The path arguments match `audit`.
Use an externally trusted `FailureExpectation` containing the target,
compiler digest, operation and property IDs, baseline SHA-256 map re-keyed
to the mutation workspace, and cold library receipt. `FailureLibrary` takes
`logic.json`, `logic-sources.json` and `proof-products.json`. The caller
supplies immutable receipts and authenticates them against the cold run.

`PlannedEdit` holds the workspace path, one-based line and exact original
and replacement lines including indentation, excluding LF. The auditor
reconstructs the unedited source and compares all baseline hashes.
`ExpectedDiagnostic::Goal` requires the compiler function name, declaration
line and column, clause, full goal label, goal line and exact rendered
statement after the colon. `Syntax` uses the approved error message and
one-based column on the edited line. Protect these inputs independently
of the failed run. Never infer them from the log under assessment.

The auditor requires a successful analysis, build failure, complete BEP
events and exactly the body, validation theorem and program theorem spawns.
It binds their inputs, outputs, failure events and diagnostics to the
measured process. A semantic rejection requires successful body and
validation steps, then the designated program theorem failure. The three
actions may run concurrently. No failed build may publish a program.

| Result | Controller treatment |
| --- | --- |
| `Ok` with `FailureClass::Eligible` | Check the independent witness, trusted claim mapping, exact diff and successful unchanged control before considering KILLED. |
| `Ok` with `FailureClass::Invalid` | Record the calibrated syntax refusal as INVALID. Never count it as a semantic detection. |
| `Err` | Record ERROR and preserve all raw evidence. Unknown diagnostics, malformed records, limits, missing logs, timeouts and ambiguous causes receive no detection credit. |

A successful mutant goes through `audit` and the controller's SURVIVED
decision. An independently identified proof record shape error needs a
specific INVALID mapping before use. The M0 grammar only recognizes the
calibrated source syntax error and the failed tactic goal form.
Seal the serialized rejection, original expectations, library and compiler
receipts, timestamps, logs, invocation and protected mutation plan together.

Replay the authenticated M0 archive with the command below. The test
verifies `checksums.txt` against `toolchain/library.lock.json`, then copies
the required bytes into private scratch directories. It checks the positive
and unchanged controls against their original bindings, both rejection
classes and altered copies of real logs, commands and input records.

```bash
out/input/rust/dev cargo test --offline --locked --lib action::failure::tests \
  -- --ignored --nocapture --test-threads=2
```

## Offline controls

Run from the repository root in the private Rust development sandbox. The
first command needs only the repository. The second runs every control,
including the three retained M0 preflight graphs, their real source trees
and the calibration data under `out/input/50548198513`. To replay a different
preflight use `env PROVEN_ACTION_FIXTURES=/repo/out/input/RETAINED_ID`
between `dev` and `cargo`. The synthetic log tests use non-ELF text and
cannot demonstrate a program proof.

```bash
out/input/rust/dev cargo test --offline --locked --test actions
out/input/rust/dev cargo test --offline --locked --test actions -- --include-ignored --test-threads=2
out/input/rust/dev cargo clippy --offline --locked --test actions -- -D warnings
```

## Retained M0 build

Use the following separate command for one actual archived build. Supply
the archive path inside the sandbox and the two absolute worker paths from
the trusted controller. Supply the digest for that exact `binding.json`
from the authenticated run manifest. The test reads the compiler pin from
`toolchain/compiler.lock.json`. For M0 include the authenticated upstream
library folder. For an isolated SDK build with no matching projections,
omit the `PROVEN_ACTION_LIBRARY` line and record that the library comparison
remains outstanding.

```bash
out/input/rust/dev env \
  PROVEN_ACTION_REPLAY="${BUNDLE_IN_SANDBOX:?}" \
  PROVEN_ACTION_TARGET="${TARGET_LABEL:?}" \
  PROVEN_ACTION_WORKSPACE="${WORKER_WORKSPACE:?}" \
  PROVEN_ACTION_ORIGINAL="${WORKER_BUNDLE:?}" \
  PROVEN_ACTION_SEAL="${TRUSTED_BINDING_SHA256:?}" \
  PROVEN_ACTION_LIBRARY="${LIBRARY_IN_SANDBOX:?}" \
  cargo test --offline --locked --test actions hosted_programs_and_requested_replay \
  -- --ignored --exact --nocapture
```

The regular M0 worker uses `/home/runner/work/Proven/Proven/out/build/external`.
Its build bundles are under `/home/runner/work/Proven/Proven/out/build/evidence`.
The original package and target are selected explicitly in the replay test.

| Label | Relative bundle | Source root |
| --- | --- | --- |
| `//:program` | `tools/outside` | `out/upstream/rattle/tests/outside` |
| `//tcp:tcp_probe` | `network-probe/tcp` | `toolchain/m0` |
| `//numeric:proof_probe` | `proof/positive` | `toolchain/m0` |

The isolated SDK worker uses a different original workspace and bundle.
Obtain those paths from its controller. Keep archives read-only and preserve
the standard library and proof error logs for independent inspection.
