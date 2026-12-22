# Native build engine

`proven::engine::compile(&Build, Request)` runs the pinned Bazel executable
from Rust. It returns an audited build or an attributed rejection. **Only
the trusted controller calls this API.** The controller owns source and
tool authorization, the external baseline, the immutable workspace, OS
isolation, publication, the independent checker and the final decision.
Never pass a candidate's own policy, executable path or claimed hashes to
the engine as trusted inputs.

## Preparation

1. Use a private x86-64-v3 Linux guest with AVX2, no network, no secrets and
   an operator-reviewed toolset. Authorize the entire input closure before
   running any workspace tool. Require a private workspace with direct
   `app/` and `runtime/` packages. An unrelated reviewed root package can
   remain in a prepared guest. Keep the workspace private and unchanged
   from authorization until all consumers have finished.
2. Set `Build.workspace` to the canonical workspace path. Set `home` and
   `evidence` to two **absent** paths under existing private parents.
   The driver creates them exclusively. Home holds a fresh Bazel output
   base. Keep both out of the workspace, SDK and cache trees. Bazel rc
   paths must be absolute UTF-8 without whitespace, control characters,
   quotes, backslashes, colons or number signs.
3. Use the reviewed `.bazelversion`, `MODULE.bazel.lock` and `MODULE.bazel`
   template at repository root. Change only `upstream/rattle` in the
   module override to the actual Rattle directory, relative to the
   workspace or absolute. Write the exact bytes from `engine::bazelrc(&build)?`
   into `workspace/.bazelrc`. This appends the approved offline repository
   cache and a private contents cache at `home/repos`, disables repository
   downloads, and selects the bundled CC for installed SDKs. There is no
   home or system rc. Do not add a user rc. Authorize these bytes before
   the first query.
4. Supply `Build.name` without a package prefix. Use the trusted
   `compiler_sha256` and authenticated bytes of
   [library.lock.json](../../../../toolchain/library.lock.json).
   `inputs` is the approved baseline by package, including BUILD files,
   ordinary source and proof modules, and any generated
   `app/src/openapi.json`. See [the action audit](../action/README.md) for
   exact source membership and the evidence format.

| Selection | Trusted inputs |
|---|---|
| `Tools::Prepared` | `bazel` is the actual ELF recorded by `evidence/bazel.sha256`, `bazel_sha256` its digest, `upstream` the detached Rattle directory containing `build/rattle`, `repository_cache` the root containing `content_addressable/sha256`. Authenticate the entire checkout, configuration and repo inputs independently. |
| `Tools::Installed` | `sdk` is the canonical installed version directory after resolving any current-version link. Supply `manifest_sha256` from the external release trust chain. The engine verifies the manifest inventory, `bin/bazel`, `lib/upstream/rattle/build/rattle` and installed repositories before launch and after a result. |
| `Tools::Resident` | Operator-only opt-in for the installed watcher. The supervisor checks the full inventory once, then holds the installation under [filesystem and process guards](../integrity/resident.rs). The path and lock must equal those measured at acquisition. Each use checks custody, the whole manifest digest and the tool pins. All command, proof, input, publication and policy checks still apply. |

Set `PROVEN_RESIDENT_SDK=1` for `proven dev` only inside a dedicated isolated
guest under exclusive operator control. Put the authenticated installation on
its own fresh tmpfs, close all writable handles and remount the filesystem
read-only with nodev and nosuid. Give the CLI no capabilities or privilege
gain, no tracer, real procfs and a private mount namespace. Exclude all other
mounts of the same filesystem and privileged writers for the entire session.
The guard cannot detect a remount restored between observations or an alias in
another namespace. Without the variable the watcher uses ordinary full
verification. An explicit request for an unavailable profile is refused.
A guard failure after acquisition invalidates the session. No
session persists across processes or transfers proof results between edits.

Use `cache_archive_sha256: None` by default. For opt-in reuse, independently
authenticate the archive against the cold receipt and measure the bytes.
Extract only the verified upstream cache into a fresh private writable
`workspace.parent()/upstream-cache`. Supply that archive digest via
`Some(...)`. For an installed SDK, include this input in the signed SDK
inventory, with the corresponding lock and provenance. The controller can
instead copy an externally authenticated pre-expanded tree if its exact
manifest was established from the same archive. The engine consumes an
already authorized tree. It does no downloads, authentication of external
signatures or extraction. Never use a previous command's cache directory
as the input. Discard the private copy after the run. A local action cache
hit cannot substitute for application or runtime verification.

## Calls and evidence

| Request | Successful return |
|---|---|
| `Request::Program` | `Run::Built` contains the verified program, no test-run receipt and the upstream receipt. |
| `Request::Tests(&suites)` | A new `Run::Built` also includes both checked test targets. Supply exactly `//runtime:runtime_test` and `//app:NAME_test` with their independently approved sets of fully qualified Rattle test names. |
| `Request::Mutation` | Use a separate, reviewed mutation workspace. Pass the approved changed input map, operation and property, exact `PlannedEdit` and a non-empty list of authorized `ExpectedDiagnostic` variants. The build profile still has the baseline map. A passing build is returned as `Built`. A controlled failure can return `Run::Rejected` only with one unambiguous attribution. |

An eligible rejection still requires a trusted witness, exact diff and
unchanged control. An invalid edit receives no semantic detection credit.
All other failures return `BuildError` with stage, message and any measured
exit code, timeout and relative log path. Preflight can fail before the
evidence directory exists. The caller must retain the error in that case.

For an ordinary program failure in `Request::Program` or `Request::Tests`,
call `engine::program_diagnostics(&build, &error)` before moving the evidence
or removing the workspace or home. The error must come from this live call.
The engine checks the exact authorized sources, tool pins, program command,
prior library receipt, timestamps, configured actions, actual spawns,
compiler output in both the process log and Bazel events, and the absence
of a program or verdict. All failed producers must report the same errors.
The renderer checks source excerpts against the bytes consumed by each
failing action. Keep `program/diagnostics.json` with `engine.error.json`
and the complete evidence tree. The JSON files alone cannot recreate
the private association between the error and the failed command.

The returned entries use the same `DevDiagnostic` structure as the
development API below. Preserve every error and map its reported goals
and source positions through the reviewed bindings. Located syntax
errors have exit code 2. Open obligations and rejected proof terms or
records have exit code 4. An unknown block, unresolved truncation or
`None` requires exit code 6. A truncated renderer list retains all
observed errors and includes `Incomplete` with the reported total.
Keep the original strict evidence if doing authorized filtered checks
to recover the missing attribution. No ordinary diagnostic contributes
a positive verdict or a mutation decision.

The driver runs the program query, optional test query, upstream-only build,
full program build and optional explicit test command. The first build
targets `@rattle//library/std` and `@rattle//bazel:checked_linux_logic`.
The independent cold and restored archives in [upstream/tests.rs](upstream/tests.rs)
reproduce the approved digest from [upstream.rs](upstream.rs). Its projection
maps each first sorted output path to the SHA-256 of compact JSON containing,
in order, owner, mnemonic, exact arguments, sorted environment map, sorted
declared outputs, and sorted input and output digest maps including cache
trees. It also checks the configured actions, compiler identity and cold
library products directly. Timestamps for cache hits belong to the origin
build. Counts include the compiler copy and hash actions. The application
and test checks require fresh local spawns.

Keep all of `Build.evidence`, including `inputs.json`, queries, commands,
raw logs, metrics, samples, BEP events, spawn records, `upstream/receipt.json`,
products, test logs and `engine.json` or `engine.error.json`. The process
group samples contain elapsed nanoseconds, summed resident KiB and member
count. They can miss brief peaks and count shared pages multiple times.
The [driver](invoke.rs) clears the environment, starts a new process group
per command, and uses the reviewed `/usr/bin/kill` helper to stop that group
on timeout. Retain the surrounding guest timeout and resource limits.

`compile_controlled(&build, request, &poll)` and
`develop_controlled(&build, only, &poll)` also honor a caller's
`Fn() -> std::io::Result<()>`. Return `Ok(())` to continue,
`ErrorKind::Interrupted` for cancellation or `ErrorKind::TimedOut` for
a deadline. Keep the error message free of sensitive data. Use a fast,
non-panicking callback that continues reporting a stop after cancellation.
The driver checks before preflight, before each file of an installed SDK
that it measures, before each command, at the child sampling interval
(200 ms), and before writing a successful receipt.
During a running command it terminates that process group and records
status 125 for cancellation or 124 for timeout. These statuses cannot
establish a verdict. Before a launch, there is no process status.
The outer controller remains responsible for other long file checks, the final
cancellation decision and cleanup of the private guest.

`products/NAME` and `products/NAME.verdict` are non-executable evidence
copies. The caller must seal and recheck all current inputs and results,
compare the candidate against the validated verdict and publish records,
obtain the independent checker decision and reverify the final bytes
before launch. No candidate becomes runnable as a side effect of this API.

## Operator test

Build the host-only Rust test binary on the authenticated guest toolchain.
The controller supplies a trusted request outside the application. This
interface exists only in the test binary. It creates `.bazelrc` if missing
or checks exact equality, then invokes `Request::Tests` and requires both
verified test targets and a matching program file.

```bash
cargo test --manifest-path tools/proven/Cargo.toml --offline --locked --lib \
  --no-run --message-format=json > "$BUILD_LOG"
engine_tests=$(jq -r 'select(.reason=="compiler-artifact" and .target.kind==["lib"] and .executable!=null) | .executable' "$BUILD_LOG")
PROVEN_ENGINE_REQUEST="$REQUEST" "$engine_tests" \
  --ignored --exact engine::tests::authorized_guest --nocapture
```

The request is a JSON object with the following fields.

| Field | Value |
|---|---|
| `workspace`, `home`, `evidence` | Absolute paths prepared as above. |
| `name`, `compilerSha256` | Application crate name and authenticated compiler digest. |
| `libraryLock`, `inputs`, `tests` | Absolute paths to the authenticated cold receipt, reviewed two-package digest map and test label to test-name array map. |
| `cacheArchiveSha256` | Omit for a cold build. Otherwise supply the independently authorized digest. |
| `tools` | An object with `kind` equal to `prepared` plus `bazel`, `bazelSha256`, `upstream`, `repositoryCache`, or `kind` equal to `installed` plus `sdk`, `manifestSha256`. |

For the local controls only, run the following in the offline Rust sandbox.
The two ignored upstream replays require the archived inputs at
`out/input/50549998132/review` and `out/input/50554661517/review`.

```bash
out/input/rust/dev cargo test --offline --locked --lib engine::
out/input/rust/dev cargo test --offline --locked --lib engine::upstream \
  -- --ignored --nocapture --test-threads=2
out/input/rust/dev cargo clippy --offline --locked --lib --tests -- -D warnings
```

## Development diagnostics

Only `proven check` and its authorized MCP equivalent should call
`engine::develop(&build, only)`. Use the same reviewed inputs, a newly
generated workspace and a fresh home and evidence path. A prefix is one
literal compiler function-name prefix. In the pinned Rattle revision,
module names precede function names with a hyphen and the compiler drops
the local crate name. Pass `Some("stock-reserve")` for that prefix.
`engine::valid_prefix` rejects paths, options, aliases, whitespace and shell
syntax. A rejected argument produces `DevKind::InvalidPrefix` before an
attempt or workspace access.

After authenticating the program graph and dedicated library build, the
driver invokes `bazel run //app:NAME.dev` with the locked flags, adding
`-- --only PREFIX` when requested. Bazel 9.3.1 redacts these arguments in
the canonical event record and the stderr launch banner. The engine
checks the exact in-memory arguments, the event's residual shape and the
banner. A passing filtered trial must echo the prefix in Rattle's own
completion message. The reviewed Rattle rule generates
its own script that invokes a theorem trial. In addition to the SDK's
usual guest tools it uses bash, mkdir, flock, cmp, rm, cat and nproc.
This is the upstream compiler's trial interface. Never use development
output as a release proof, mutation kill, program or test target.
No app runs and no app verdict or ELF is published.

| Result | Meaning |
|---|---|
| `Passed` (0) | The observed trial completed in the requested scope. This contributes no strict proof claim. |
| `Usage` (2) | Invalid or unmatched prefix or recognized source syntax failure. Preserve the phase. |
| `Open` (4) | Located, identified open obligation or rejected proof term. A failed proof does not by itself refute a property. A rejected proof record cannot establish a semantic mutation kill. |
| `Error` (6) | Infrastructure failure, unknown diagnostic or incomplete attribution. A preflight, graph, upstream or evidence error can instead return `BuildError` with its own stage and raw log. |

The outer controller maps observed error details to Appendix C. Use the
sealed bindings and source maps for operation, property, expected clause,
author location and protected dependencies. Preserve each diagnostic's
`details` as observed data, its verified generated location and every
member of `goals`. The renderer may emit several goals for a function
in one error block. Attribute only the identifiers actually reported.
Keep unknown fields null. An ambiguous required mapping needs an error,
and a confirmed witness requires separate independent evidence. Filter
untrusted text at the presentation boundary. Supply reviewed next steps,
never instructions copied from a raw tool message.

Keep `development.json` or `development.error.json`, the recorded input
map, graph and upstream receipt, and all `dev/INDEX/` directories. Each
attempt records a new invocation ID, exact command, stdout, stderr in
`launch.log`, measured exit, samples, metrics, Bazel events, spawns and
`attempt.json`. The per-attempt `reported`, `emitted` and `truncated`
refer to renderer **errors**, separately from the number of goals.
The driver keeps the primary diagnostic list even on truncation.
For a truncated list of distinct function failures it runs filtered
checks inside the same private development workspace. Candidate function
names come from the sealed source. Only an observed exact function
match extends the list. An unavailable or ambiguous recovery keeps
the diagnostic set incomplete and returns 6. Keep the attempt logs even
for repeated or unrelated findings. The controller must also combine
independent policy, freshness and manifest failures in the PRD order.

The host-only `engine::tests::authorized_development` test uses the same
operator request as `authorized_guest`. Omit `tests`, provide the expected
numeric `expected` exit code and optionally `only`. See the separate
[calibration probe](../../../../toolchain/devtest/README.md). Local parser
controls include archived renderer replays when the named inputs are
available.

The two captured development regressions additionally require the
operator's checked subset at `out/input/replay-checks/dev-50560709832`.
The original run stopped before the syntax trial and the final recovery
check. Replay covers the upstream event ordering and the primary
diagnostic list. The separate guest probe exercises both remaining paths.

```bash
out/input/rust/dev cargo test --offline --locked --lib engine::dev::
out/input/rust/dev cargo test --offline --locked --lib \
  engine::dev::tests::archived_compiler_messages -- --ignored --exact --nocapture
out/input/rust/dev cargo test --offline --locked --lib -- \
  engine::dev::trial::hosted_trial_messages \
  engine::dev::tests::hosted_ordinary_parser \
  engine::upstream::tests::reordered_bep_requires_unique_complete_successors \
  --ignored --nocapture
```

The ordinary renderer controls use raw primary diagnostics as parser
inputs. Separate action replays require the sealed M0 and malformed-record
archives at `out/input/50549998132/review` and `out/input/50556451951/review`.
Neither replay substitutes for a fresh failed two-package build in the
authorized guest.

```bash
out/input/rust/dev cargo test --offline --locked --lib -- \
  action::failure::tests::hosted_ordinary_diagnostics \
  action::linked::tests::hosted_proof_record --ignored --nocapture
```
