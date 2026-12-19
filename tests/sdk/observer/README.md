# SDK launch observation

[SDK06](../../../docs/reviews/sdk-v1.md#rust-cli-boundary) requires inspection of launches through the native Rust CLI. Python may perform separate host tasks and independent tests. Delegating parsing, workflow control, presentation or diagnostics to Python violates the approved boundary. The controller identifies processes. The release reviewer determines their purpose, checks the Rust implementation and verifies source and artifact provenance.

## Preflight

Run from an ordinary shell in a disposable, reviewed Ubuntu 24.04 GitHub-hosted x86-64 job. The Actions runner markers, compiler and temporary directory must be available. The destination must be new with an existing parent. The [workflow](../../../.github/workflows/observer.yml) keeps the output even on failure.

```bash
bash tests/sdk/observer/preflight.sh "$GITHUB_WORKSPACE/out/build/evidence/sdk-observer"
```

This runs the same [controller](controller.sh) as the SDK captures, with a fixed set of [stimuli](launch.c). It checks a short executable, a burst of immediate exits, a nested child, a shebang helper and a same-PID replacement by a renamed Python executable. It also checks that the operator-owned Python runner remains separate. These fixtures never provide SDK acceptance evidence.

The controller compiles the observer outside the guest. It creates private PID, mount and network namespaces and a fresh chroot, brings up only loopback, and mounts the operator tools and a minimal userland. No VM-wide tracing, tracefs changes, persistent kernel settings, package installs or service actions are used. The C parent must be PID 1 inside the disposable namespace. Its only worker drops groups and root permissions, sets no-new-privileges and blocks until the parent has attached its event descriptors. It closes the descriptors before the interpreter starts. There is no debugger, ptrace, signal interception, syscall interposition or product code injection.

## Using the controller

The [rehearsal instructions](../README.md) describe the two real captures. Archive verification, installation, controller trust, source review and generation of the independently checked action ledger are external responsibilities. Never run an unreviewed archive, candidate or controller.

| Invocation after `bash tests/sdk/observer/controller.sh` | Subject and mounts |
| --- | --- |
| `exercise OUTPUT WORK SDK_ROOT PLAN SESSION [CLI_RELATIVE]` | Run the installed CLI directly. Mount the authenticated SDK read-only at `/sdk`. Resolve the CLI below that root, defaulting to `bin/proven`. Copy the independent plan read-only. |
| `standalone OUTPUT WORK APPLICATION EXPECTED_SHA256 SOURCE_SESSION SESSION` | Start the separately verified application file at `/application` in a fresh guest without mounting the SDK. Use a distinct session ID. |

Keep both new directories outside the installation. Use an ordinary unpacked directory tree free of nested mounts. `WORK/guest` holds the new user environment and created project. `OUTPUT/result/capture` holds the command transcripts and HTTP captures. Protect the host output directory and seal all evidence immediately after capture. The collector writes raw kernel data outside the chroot. Its observer has no dependence on credentials or a background service.

The probes supply fresh HOME, TMPDIR and XDG_CACHE_HOME. The exercise PATH contains the installed CLI directory and the guest's restricted system directories. The operator interpreter resides under `/operator/python` outside PATH. The trusted controller measures immutable executable images in `images.json` before the worker starts. Supply additional reviewed executable identities via the plan's `observerImages`. Leave uncertain roles for individual review.

## Attribution and integrity

1. [collect.c](collect.c) opens one software dummy perf event per allowed CPU for the **specific positive worker PID**, with inheritance enabled. It collects fork, exit, exec-marked COMM and executable MMAP2 metadata in the monotonic clock domain. It records no stacks, process memory, environment or child command line. The operator harness records the exact direct argv independently.
2. [decode.py](decode.py) merges the CPU streams by timestamp. A direct child matches the controller's recorded PID and launch window. The fork records carry the scope to descendants, including children executing immediately and processes replacing themselves. The operator runner stays in a separate list. Worker launch failures, unaccounted children, unresolved ancestry, lost records, incomplete exits and unmapped execs prevent a complete observation. The adapter waits briefly for descendants after the worker finishes. Preserve any incomplete collection.
3. The first file-backed executable mapping following an exec identifies the loaded image on this Linux guest profile. Device and inode bind the mapping to the measured immutable image. The catalog matches interpreter aliases by digest. A known Python filename, a Python digest, a mapped Python library or a previously unclassified image requires review unless independently identified as the live checked application. The operator also records the actually running image through procfs. These are complementary observations.
4. [inspect_exec.py](inspect_exec.py) binds the raw stream, metadata, session and image catalog into `observationId`. `observation.json` is a derivative for inspection. [The audit](../audit.py) reconstructs the observation from raw files and compares it with the independently frozen ledger reference. It checks the compiler identity against validated proof actions. It does not infer a verdict from a launch, require the compiler to start anew for each command or count cached actions as executed.

Preserve `collector.json`, `events.perf`, `images.json`, `result/capture/session.json`, the complete session tree, `source.sha256`, `build.sha256`, `kernel.txt`, `collector.log`, `events.jsonl` and `observation.json`. Record the controller revision and hosted run identity as well. A raw rebuild of the observation on the trusted host uses the following command.

```bash
python3 -IB tests/sdk/observer/inspect_exec.py "$OUTPUT" \
  "$OUTPUT/result/capture/session.json" "$OUTPUT/images.json"
```

## Purpose review

An unresolved purpose returns 6 and lists `needsReview`. The unmodified captured session can be reviewed afterwards. Do not edit the trace or omit a helper. Check the command's Rust call site and the actual utility implementation, arguments and input binding using independently captured source and build evidence. If those records cannot resolve the purpose, retain the gap. A Python invocation in itself is insufficient to identify delegation.

The authenticated external JSON decision file must identify `reviewer`, the exact `observationId`, and `decisions` keyed by event ID. Cover every pending event. An additional decision can flag a delegated operation found by source review. Each decision supplies the following fields.

| Field | Contents |
| --- | --- |
| `role` | `host-utility`, `test-oracle`, `bootstrap-utility`, `native-tool` or `delegated-cli`. The bootstrap classification never permits rebuilding the compiler in the public quickstart. |
| `reason` | Specific explanation of the observed work and why it fits the role. |
| `file`, `sha256` | Evidence file relative to the decision file and its exact digest. Keep the reviewed code, invocation and supporting observations with the evidence. |

```bash
python3 -IB tests/sdk/observer/inspect_exec.py "$OUTPUT" \
  "$OUTPUT/result/capture/session.json" "$OUTPUT/images.json" --review "$DECISIONS"
```

The observation command returns 0 for complete reviewed launch coverage, 3 for confirmed delegation and 6 for gaps or infrastructure errors. The preflight switch is solely for the fixed fixture. The audit never uses that switch. Kernel metadata cannot establish the absence of an embedded interpreter or identify the implementation language of an ELF. Independently inspect the pinned Rust source, dependencies, Cargo.lock, executable and helper provenance. The reviewer and operator are part of the trust boundary.
