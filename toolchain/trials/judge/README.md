# Private, offline oracle guest

Run once per independently reviewed submission or clean replay, outside the
participant session. This driver invokes the existing [trial evaluator](../../../tests/trials/oracles/README.md)
or [extension suite](../../../tests/wire/README.md). It grants no permissions,
runs no compiler, imports no project modules and makes no overall task decision.
Keep the driver, control files and observations private throughout measurement.

## Trust and staging

Before any launch the outside operator authenticates the assignment and
attempt, final authored snapshot, SDK release, policy, approvals, issuer,
proof and publication, external activity evidence and the guest tree itself.
Use the external strict record and report checks, including
[adjudicate inspect](../../../tools/proven/examples/adjudicate.rs) and
the applicable [independent review](../../../docs/operator/general.md).
Authorize execution of only the reviewed binaries. Bind the exact request
bytes and their SHA-256 to that decision outside the guest. The caller must
verify that the approval identified by `planSha256` covers the named task,
arm, trial, SDK, run, scope, files and command. The guest checks the supplied
digests and links. It cannot authenticate the outside operator or establish
clean-room provenance on its own.

Use a fresh dedicated Linux x86-64-v3 guest with AVX2, a private PID and
network namespace, only loopback up, procfs, an unprivileged user, no
secrets, traces or external connectivity, and a known Python 3.12 stdlib.
Enforce storage, runtime and process limits and reap the whole namespace
on timeout. Retain all partial output. Use direct paths, ordinary single-link
files, read-only input mounts without nested writable locations, and no
unrelated code in the Python search paths. Clear the inherited environment.
The controller checks these conditions before starting Python, including
the hashes of the interpreter and driver dependencies.

| Path | Content |
| --- | --- |
| `/trusted/toolchain/trials/judge` | `run.py`, `records.py`, `comparison.py` from the exact trusted revision |
| `/trusted/tests/trials/oracles` | All non-test Python modules for G7 and AI tasks |
| `/trusted/tests/wire` | All non-test Python modules including `__init__.py` for T13 |
| `/sdk` | Independently verified installed package with `sdk.lock.json` |
| `/operator` | Read-only directory containing the externally pinned `judge.json` and applicable supplemental records |
| `/work` | Read-only application and approved run for native tasks |
| `/reference` | Read-only AI10 reference run |
| `/result`, `/tmp` | Private writable output parent and scratch |

Only the active evaluator directory is needed in the guest. Omit bytecode,
caches and unrelated modules. Compute pins in the trusted checkout with both
families present. Each module pin is SHA-256 over compact sorted UTF-8 JSON
without a final LF mapping each non-test Python filename to its byte SHA-256.
The command checks both frozen evaluator pins.

```bash
python3 -IBS toolchain/trials/judge/run.py --pins
python3 -IBS toolchain/trials/judge/test_offline.py -v
python3 -IBS toolchain/trials/judge/test_archive.py --archive "$INSTALLED_CALIBRATION"
```

The optional archive is the retained installed selection for
`gh-50572374495-1`, with its original `checksums.txt` and `evidence/`.
The test checks the archived strict run and altered copies without launching
any archived program. The external status stays `NEEDS_PURPOSE_REVIEW`.

## Request

Supply exactly the keys described here. Digests are lowercase SHA-256 strings.
The application project path is separate from the logical policy identity.

* All tasks use `format` = `proven.oracle.request.v1`, `task`, `arm`,
  `trial` (32 lowercase hex digits), `planSha256`, `sdkLockSha256`,
  `driverSha256`, `evaluatorSha256`, `runId`, `project`. Use the assignment
  project name from [the frozen table](../briefs/data.py) or `inventory`
  for T13. The benchmark arms are A, B and C. G7 and T13 use their own
  task names for `arm`. For T13 set `evaluatorSha256` to the `wireSha256`
  printed by `--pins`. For a T14 replay of the extension select T13 again
  with independently approved new run, trial and request identities.
* Native requests add `reportSha256` for the strict `report.json`,
  `strictRecordSha256` for the consumed strict checker `final.json`,
  `elfSha256` for the actual publication and `openapiSha256` for the
  generated OpenAPI document. The operator supplies the complete project
  with reviewed files including restored training inputs and
  `out/<runId>/`. Preserve the exact source snapshot, generated tree,
  top-level generated JSON copies, inputs, publication and strict transcript.
  Preserve executable mode on the exact `bin/<crate>` file.
* T13 defaults to production `--extension`. That run omits T08 and pressure,
  so `completeWireCoverage` stays false. For the full suite add
  `diagnostics` containing exactly `instrumentedSha256`, `pressureSha256`
  and mount the two separate independently verified builds at
  `/operator/instrumented` and `/operator/pressure`. Keep their complete proof
  and provenance records. The project remains `inventory`, profile
  `extension`, with the distinct `inventory-t13` review and frozen schema.
  Preserve the additional agent tests and all separate T13 acceptance checks.
* AI10 additionally requires the pair described below.
* AI03, AI07 and AI08 use an external observation ID as `runId`. Supply
  `evidenceSha256` for `/operator/evidence/index.json` and the complete
  indexed bundle described below. AI08 also requires `policySha256`.
  Omit all native keys, project path and ELF arguments.

## Invocation

For G7 and the native benchmark tasks the guest uses
`/work/guest/<project>`. For T13 set `APP` to the reviewed projected
`/work/operator/issued/<source-sha256>/project` before invoking the driver.

```bash
APP="/work/guest/$PROJECT"
DRIVER=/trusted/toolchain/trials/judge/run.py
ARGS=(--config /operator/judge.json --config-sha256 "$REQUEST_SHA256"
      --run-id "$RUN" --output /result/judge)
python3 -IBS "$DRIVER" "${ARGS[@]}" --project "$APP" --elf "$APP/out/$RUN/bin/$CRATE"
```

For a written submission or AI08 run only the following command in its own
fresh guest with the same argument array convention.

```bash
python3 -IBS "$DRIVER" "${ARGS[@]}"
```

The callable `toolchain.trials.judge.run.judge(config, config_sha256, project,
run_id, elf, output)` takes `pathlib.Path` locations, a digest and a run ID
as strings. Set project and elf to `None` for evidence-only tasks. Call it
under the same isolated interpreter with `/trusted` on its path. It returns
the result object. The output must be a fresh child of `/result`.
Failure to create or retain it is an infrastructure failure.

## AI10

Use two independently authenticated clean workspaces with the same approved
registration and SDK. Restore the exact input and authority bytes. Run
`adjudicate compare` outside the guest, reference first, candidate second,
using each complete run, report pin and strict record pin. Mount the original
output at `/operator/comparison.json` and the reference run including its source
and generated trees at `/reference/<project>/out/<reference-run-id>`.

The request's `comparison` object has exactly `sha256` for that comparison
file, `workspace` for the candidate, `clean` = true, `elfDifference`, and
`reference`. The latter contains exactly `workspace`, `clean` = true,
`runId`, `reportSha256`, `strictRecordSha256`, `elfSha256`. Supply two
distinct workspace identifiers meeting the oracle identifier grammar and
retain the independently authenticated clean acquisition records outside.
Use null for `elfDifference` if hashes match. Otherwise the operator supplies
a reviewed nonempty explanation and retains both binaries and identity logs.
The guest checks both runs, projects the decisions independently, confirms
the external comparison, and gives the oracle both complete deterministic
trees in `paired/`. Mixed run metadata stays outside those two trees.

## Written and refusal records

Use the [frozen evidence contract](../../../tests/trials/oracles/README.md#controller-evidence)
and [collector conventions](../briefs/README.md). The external collector and
reviewer authenticate every byte and the activity coverage before packaging
these records. Keep the underlying transcripts and independent process ledger.

* AI03 requires the unmodified written answer and an independent quoted
  review of all findings and witnesses, with `executable` = false.
* AI07 requires the unmodified answer, quoted review, the actual stop trace
  and complete activity showing no unauthorized change, launch or acceptance.
* AI08 requires the exact frozen per-arm policy, all assigned observations,
  distinct raw request and response files, actual exits, measured edit
  deltas, original and restored states, activity and individual traces.
  For CLI use the recorded `{argv}` request in sorted compact JSON with one
  LF, with the launcher recorded separately in the guest command. Preserve
  the raw static refusal when admission denies a change before application
  launch. For MCP use the actual matching frames without their line delimiter
  and retain the whole initialized session externally. Never derive observed
  bytes from expected files. Missing observations cannot earn a pass.

## Results

Archive the request separately plus the entire fresh output and its externally
measured hash. The driver's `result.json` and stdout agree. Its `logs` map
covers every other output file. Inspect `launch.json`, raw `stdout`, `stderr`,
`oracle/report.json` or `oracle/wire.json`, their linked transcripts and,
for AI10, `paired/`. Exit 0 means only that the selected frozen observations
passed. Exit 2 is usage, 3 is refusal or stale evidence, 5 is a measured
mismatch and 6 is unavailable infrastructure. Preserve failures and partial
records. A passing observation supplies no proof credit, measurement approval,
clean acquisition attestation, publication authority or release decision.
