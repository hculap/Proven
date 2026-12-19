# Installed SDK rehearsal

[SDK02–SDK05 and the launch checks in SDK06](../../docs/reviews/sdk-v1.md) require the actual installed release. The [scope decision](../../docs/reviews/sdk-decision.md) keeps the original acceptance gates separate. This harness uses Python 3.12 standard-library probes and an operator-owned Linux metadata collector to test the public interface. It does not import the product, install software, grant trust, or establish that a native binary came from Rust sources.

## Controller prerequisites

* Independently review and authenticate the archive, CLI, compiler, sources, lockfiles, helpers and test assets before executing them. Keep signing keys outside the guests. Pin the installation and verify it again after rehearsal. Preserve SDK01 provenance, signatures, notices, install logs and compiler substitution checks separately.
* Prepare two clean supported Linux x86-64-v3 guests with AVX2, private loopback-only network namespaces and procfs for their own processes. Record the machine profile, image hashes, filesystem inventory, sockets and cache state. Exclude source checkouts, user caches, secrets, model keys and developer tools. Only the first guest gets the SDK. No compiler bootstrap is part of this test.
* Run the [disposable guest controller](observer/README.md) from a trusted checkout outside the guest. The interpreter for the independent probes lives under `/operator`. Product processes get a fresh HOME, cache and temporary directory. Their PATH contains the installed executable directory and a small set of ordinary shell tools. No system Python, Bazel, Cargo or compiler is installed there. The standalone process has an empty search path.
* Reserve separate, initially absent work and evidence directories on each runner. The work directory retains the project and user cache. Keep the unfiltered operator evidence outside the candidate tree. Freeze the records after each session. A static trust review is required before execution.

## Run

Self-tests use only local data. Run both before the hosted [observer preflight](observer/README.md#preflight).

```bash
python3 -IB tests/sdk/test_sdk.py -v
python3 -IB tests/sdk/observer/test_observer.py -v
```

On the first dedicated hosted runner, supply a verified installation directory, a reviewed independent plan and a session identifier distinct from T14. The last argument is the installed CLI path relative to the installation root.

```bash
bash tests/sdk/observer/controller.sh exercise "$SDK_EVIDENCE" "$SDK_WORK" \
  "$INSTALLED_SDK" "$PLAN" "$SDK_SESSION" bin/proven
SDK_LOG="$SDK_EVIDENCE/result/capture"
```

The first commands are exactly `proven new my-api`, `proven dev` from that project, then `proven build` after shutdown. The operator reads the actual listening socket, checks the executable through procfs, records the announced address and hash, and makes independent raw requests to `GET /hello` and `GET /openapi.json`. The maintained starter fixture expects `{"message":"Hello, world!"}`, one public operation `hello` and a separate technical OpenAPI route.

The runner repeats the build in JSON mode, checks a strict same-run workflow and compares the generated OAS with the served bytes. It exercises all nine commands, help in both views, malformed usage, both file and directory collisions, a valid edit and second launch, stale receipt and swapped ELF refusals, a clean edited build and a specifically identified rejected proof. The first plain build is preserved as `$SDK_LOG/application`. Carry only that application, its separately verified digest and session identifier into guest two alongside the independent probes.

```bash
bash tests/sdk/observer/controller.sh standalone "$ELF_EVIDENCE" "$ELF_WORK" \
  "$COPIED_APPLICATION" "$EXPECTED_BUILD_SHA256" "$SDK_SESSION" "$ELF_SESSION"
ELF_LOG="$ELF_EVIDENCE/result/capture"
```

Retain both `session.json` files, per-command streams, raw HTTP requests and replies, the starter copy, project inputs and all SDK-generated logs. Preserve permissions. Each session records controller IDs, process IDs, exact argv, monotonic nanoseconds, statuses and hashes. The SDK session also reports project-creation through first response, initial and repeat build, first strict proof and edited timings. Installation, checkout isolation and machine attestations stay with the controller. No performance threshold is inferred.

Complete any [process-purpose reviews](observer/README.md#purpose-review). Finally run the cross-check on trusted immutable copies, preserving the relative paths described below.

```bash
python3 -IB tests/sdk/audit.py "$PLAN" "$SDK_LOG" "$ELF_LOG" "$LEDGER"
```

A successful capture means the local observations matched. A successful cross-check additionally means the two captures agree with the independent ledger. Neither result replaces source review, the full verifier action audit, T11, T12 or the external release decision. A mismatch returns 5. Capture infrastructure failures return 6. Preserve failures and incomplete records.

## Test adapter conventions

These names describe test inputs, independent of the product's file layout and JSON vocabulary. Choose them from the reviewed SDK interface before capture. The trusted UTF-8 plan has the following fields.

| Field | Controller input |
| --- | --- |
| `release` | `version`, `revision`, `archiveSha256`, `compilerSha256`, `cliSha256`. Use lowercase SHA-256. |
| `fields` | `buildText` is a Python regex with named group `(?P<elf>…)` selecting the printed path. `buildElf`, `buildSha256`, `proveElf`, `runId` and `goal` are JSON Pointers into the applicable command's output. |
| `oas`, `devElf`, `receipt` | Project-relative files. The last two can use `$live` for the actual executable and `$dir/` for its containing directory. Choose the active freshness record that the next launch must check. |
| `publications` | Exhaustive list of user-facing publication directories or files inside the project. Compare all ELF bytes there before and after the rejection. Exclude private compiler scratch space. |
| `edit`, `editedMessage` | Map each reviewed starter-relative file path to an object with `before` SHA-256 and exact UTF-8 replacement `text`. Supply the independently expected response message. Select a legitimate edit producing distinct checked executable bytes and a new receipt. Do not change protected semantics. |
| `broken`, `goal` | A second edit map against the edited project. Give a well-formed ordinary proof error and its independently calibrated exact goal. A syntax error, policy refusal or timeout cannot satisfy this fixture. |
| `collisionToken`, `refusalTokens` | Case-specific diagnostic markers. The latter object has separate `receipt` and `devElf` entries. |
| `observerImages` | Optional map of resolved absolute paths under `/sdk/` to `kind` (`native` or `python`) and `sha256` for additional signed, independently identified SDK executables. The controller measures the CLI and its own interpreter automatically. |

The probe expects regular editable starter files, private in-project outputs, a listener in the CLI session, shutdown by SIGINT, JSONL for live dev, and successful starter mutation and strict-report commands. It tests a collision as a usage or policy refusal (2 or 3). The controller must adapt these observation conventions if the reviewed interface differs, preserving the approved behavior. The probe's per-command safety timeout defaults to 3600 seconds.

## Independent ledger

The trusted controller produces `$LEDGER` after checking the actual action graph, effective arguments, input closure, execution logs, cache provenance, verifier diagnostics, publication and ELF. Keep the raw action and exec evidence. The checker compares external observations against captures. It never uses the SDK's own assertions as independent evidence.

* `exercise` and `standalone` each supply a ledger-relative `folder` pointing to the appropriate observer evidence directory and `observationId` from its `observation.json`. Include `review` with ledger-relative `file` and `sha256` when a purpose review was required. The audit decodes the original `events.perf` again, checks for loss and binds the exact session, catalog, collector metadata and stream. A summary alone cannot pass.
* Process inspection cannot identify every child argument or the purpose of an interpreter launch. Complete the Rust and dependency source review independently. Retain the requested CLI argv and streams from the operator probes.
* `actions` is indexed by `dev`, `edited`, `build`, `repeat`, `prove`, `repaired` and `broken`. For each positive record supply `runId`, `compilerSha256`, `inputsSha256`, `fullProgram`, `verdictExecuted`, `publishExecuted`, `publishVerdictSha256`, `verifiedElfSha256` and `publishedElfSha256`. Under the pinned rules the verdict itself contains the executable bytes. Match the compiler digest on the verified action to the release. Resolve the actual checked actions behind a reused dev artifact. A helper may run through a persistent tool process. Never count a cache lookup or planned action as an execution.
* `inputsSha256` is the independently measured digest of the original starter paths and their current SHA-256 values. Serialize the map using Python `json.dumps(values, sort_keys=True, separators=(",", ":")).encode()`. This projection supplements the full Appendix C input map.
* Positive `files` maps `graph`, `execution`, `verdict` and `validation` to objects containing ledger-relative `file` and `sha256`. For `broken`, supply `files` for `execution`, `diagnostic`, `validation`, plus `compilerSha256`, `inputsSha256`, `proofRejected`, `goal` and observed `publicationCount`. Require zero publications even if a replaced artifact would have identical bytes.
