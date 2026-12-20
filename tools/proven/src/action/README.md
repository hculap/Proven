# Rattle action audit

This Rust module checks evidence from the pinned Bazel 9.3.1 build of a
single Rattle binary or a linked application, runtime and test harnesses.
It inspects retained evidence without running the compiler. Keep trust
review, source immutability, tool and library
authentication, final mutation decisions, publication permissions and launch
checks in the controller. Never accept a planned graph as a proof.

## Single program

1. After policy approval, use the protected Bazel startup and analysis arguments
   recorded in [archive.rs](archive.rs). Pass the original jsonproto bytes and a
   canonical label such as `//pkg:crate` to `Plan::parse`. The crate uses the
   checked-in [stdlib](../../../../toolchain/stdlib.json) and
   [dependency](../../../../toolchain/edges.json) pins at compile time. The
   supported dependency in this profile is the pinned standard library.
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

## Linked application and runtime

[The hosted probe](../../../../toolchain/cycle/link/observe.py) captures
the upstream rules. An application has packages `app/` and `runtime/`,
targets `//app:NAME` and `//runtime:runtime` and uses the pinned
`@rattle//library/std`. The user-facing CLI must supply independently
reviewed sources and compiler identity. Never trust a receipt solely
because it is present in the application or its build directory.

1. Authenticate the controller, workspace, Bazel and Rattle distributions,
   rules, library, configuration and source policy before running any tool
   from the input. Create an isolated working copy and a fresh evidence
   folder called `link` here. Keep this folder outside the workspace.
2. Construct `LinkedProfile::pinned(name, compiler_sha256, library_lock_bytes,
   cache_archive_sha256, inputs)`. Supply the exact authenticated
   [cold library receipt](../../../../toolchain/library.lock.json).
   Default to `None` for the disk cache. Only pass `Some(sha256)` for a
   separately measured and approved pristine upstream-only archive, extracted
   by the controller into a fresh `<workspace-parent>/upstream-cache`.
   The checker compares the lock, compiler, archive identity, consumed
   library products and checked logic. The controller must also verify
   archive provenance, extraction, isolation and freshness. A reused
   application or runtime build is ineligible.
3. Use a protected `BTreeMap<String, Digests>` keyed by `app` and `runtime`.
   Each entry maps **all** package-relative regular files to lowercase
   SHA-256. Include `BUILD.bazel`, `src/*.rt`, `specs/`, `lemmas/` and
   `proofs/` modules. The app can include `src/openapi.json`. Upstream
   `rules.bzl` declares all of `src/**` as source inputs. Require this file
   on the same edges as `src/main.rt` and independently validate its
   generated embedding in the program. Save the actual map in
   `link/inputs.json` and call `profile.verify_inputs(workspace, link)`.
4. For app and test queries call `profile.plan(jsonproto_bytes, tests)`.
   Inspect `actions`, `required`, `checksum` and `binary`. The graph lists
   unrequested products too. Each required action needs fresh evidence.
5. From the same immutable workspace, build then run both explicit test
   targets, using the exact command and evidence layout below. Call
   `audit_linked(workspace, link, &profile, original)`, then
   `audit_linked_tests(workspace, link, &profile, &program, &required, original)`.
   Use `None` for live paths or `Some((worker_workspace, worker_link))`
   for separately established absolute worker paths.
6. Supply `required` as a protected `BTreeMap<String, BTreeSet<String>>`
   of fully qualified test names for each of `profile.test_targets()`.
   Require a non-empty set for each. The checker reconciles the generated
   scripts, published harnesses, test lists, invocation IDs, runfiles,
   local executions, output and events. A passed Bazel label alone is
   insufficient. The second invocation can consume only the verified
   runtime products from the first invocation as local dependencies.
   Keep both receipts, raw evidence and protected expectations under the
   external run seal. Review and test the actual published app ELF separately.

### Controller capture

These are argv templates. Supply the actual absolute `LINK`, distinct
UUIDs and approved application name. Set the cache array only in the
explicitly authenticated mode above. Use the reviewed workspace rc,
including `--nocache_test_results` and `--test_output=all` for tests.
The controller measures each process, captures stderr and combines it
with stdout for build and test. Preserve the aquery stdout bytes separately.

```bash
base=(bazel --nosystem_rc --nohome_rc --batch)
flags=(--define checked=off --lockfile_mode=error --jobs=4)
cache=()
query=(--include_commandline --include_param_files --output=jsonproto)
"${base[@]}" aquery "${flags[@]}" "${cache[@]}" "${query[@]}" \
  "deps(//app:$NAME)" > "$LINK/program.json"
"${base[@]}" aquery "${flags[@]}" "${cache[@]}" "${query[@]}" \
  "deps(set(//runtime:runtime_test //app:${NAME}_test))" > "$LINK/tests.json"
"${base[@]}" build "${flags[@]}" "${cache[@]}" \
  "--invocation_id=$PROGRAM_UUID" \
  "--execution_log_json_file=$LINK/program/spawns.json" \
  "--build_event_json_file=$LINK/program/events.jsonl" "//app:$NAME"
"${base[@]}" test "${flags[@]}" "${cache[@]}" \
  "--invocation_id=$TESTS_UUID" \
  "--execution_log_json_file=$LINK/tests/spawns.json" \
  "--build_event_json_file=$LINK/tests/events.jsonl" \
  //runtime:runtime_test "//app:${NAME}_test"
```

In the opt-in mode use `cache=("--disk_cache=$WORKSPACE_PARENT/upstream-cache")`
on every invocation. Record processes following
[invoke.py](../../../../toolchain/invoke.py) as `program-graph`,
`tests-graph`, `program/launch` and `tests/launch` under `link/`.
Each record has suffixes `.command.json`, `.metrics.json`, `.exit`
and `.log`. The experiment also retains its raw timing data.
Copy the published ELF and its verdict to `link/products/NAME` and
`link/products/NAME.verdict`. The original calibration captured both
directly under `link/`. Competing locations fail. When retaining the
per-target test logs, copy both `test.log` and `test.xml` for each suite
under `link/testlogs/runtime/runtime_test/` and
`link/testlogs/app/NAME_test/`. The checker verifies those files against
the XML spawn digests. The process log, execution log and BEP are mandatory
in either case.

### Linked rejections

Use the program query and build only, in a fresh mutation workspace.
The profile, `profile.sources()` and `profile.failure_library()` describe
the approved unmodified baseline. The new `link/inputs.json` records the
mutated files. Verify the approved edit before launch. The post-build
`audit_linked_failure(workspace, link, &profile, &expectation, original)`
reconstructs the baseline, requires fresh runtime actions, checks the
failure rules below, and rejects any published output. Missing actions
or ambiguous attribution return an error. Re-run a passing mutant through
`audit_linked` with its approved mutated input map.

The replay command below uses the authenticated archives from
`out/input/50554661517/review` and `out/input/50556451951/review`.
The latter's malformed proof is a third package with a warm runtime.
Only the fixture test reuses the previously audited runtime to measure
the diagnostic. It also checks that the capture fails as a standalone
fresh rejection. A real linked release failure requires its own capture.

```bash
out/input/rust/dev cargo test --offline --locked --lib action::linked::tests \
  -- --include-ignored --nocapture --test-threads=2
```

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
| `Ok` with `FailureClass::Invalid` | Record the calibrated syntax or malformed proof refusal as INVALID. Never count it as a semantic detection. |
| `Err` | Record ERROR and preserve all raw evidence. Unknown diagnostics, limits, missing logs, timeouts and ambiguous causes receive no detection credit. |

A successful mutant goes through `audit` and the controller's SURVIVED
decision. For an independently approved unknown-field diagnostic use
`ExpectedDiagnostic::ProofRecord` with the exact `proofs/*.antt` path,
one-based line and column, field and record names without backticks and
`fields` as rendered by the compiler including backticks. A malformed
record requires a successful body and both theorem failures at the
approved site. It can result from a one-line Rattle edit. A dedicated
proof-file control may replace one line with an exact reviewed block.
Other record diagnostics need separate calibration.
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
