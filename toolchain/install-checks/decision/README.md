# Installed checker controls

This AG05 exercise observes the signed SDK without `PROVEN_AUTHORITY`, an
operator bundle or a prepared cache. The product derives the Hello policy
and its own private state from the installed SDK. Its default MCP grant is
read-only. Use the separate prepared controls for granted MCP actions,
legacy framing and the full command matrix, and the protected CI controls
for external status publication. These observations cannot establish an AnTT
theorem or authorize a release.

## Stage one reviewed SDK

Independently authenticate the public descriptor with the release operator
per `toolchain/trials/release_import.py`. Retain its exact SHA-256 outside
the checkout. The ticket accepts one descriptor and no command, source URL,
project, session, credential or checker override. Review the source and
operator changes before staging. The controller must contain the same
downloader, installer, signing workflow, Hello fixture and toolchain locks
as the signed source. R4 uses the downloader before `7ad8656`. R5 and R6
each require their own descriptor, matching scripts and external review.

For R4 only, the following constructs a candidate controller on the earlier
compatible base from the reviewed observer commit `$OBSERVER`. Use a fresh
private `$STAGE` directory. This uses a temporary index, leaving the working
tree and refs unchanged. Inspect the complete diff before using the result.

```bash
BASE=612a16264f50b0d25986d00fee6415ee9d0626b3
REVIEWED=$(
  set -e
  export GIT_INDEX_FILE="$STAGE/observer.index"
  git read-tree "$BASE"
  git restore --source="$OBSERVER" --staged -- \
    .github/workflows/installed-controls.yml toolchain/install-checks/decision
  TREE=$(git write-tree)
  git commit-tree "$TREE" -p "$BASE" -m 'ci: stage the installed controls with the R4 installer'
)
git diff "$BASE" "$REVIEWED"
```

For later releases use the separately reviewed controller at `$REVIEWED`
with its matching installer. Validate inputs and prepare the local detached
ticket as follows.

```bash
D=toolchain/install-checks/decision
python3 -IBS "$D/test_offline.py" --source "$REVIEWED" \
  --descriptor "$DESCRIPTOR" --sha256 "$PIN"
python3 -IBS "$D/ticket.py" --source "$REVIEWED" \
  --descriptor "$DESCRIPTOR" --sha256 "$PIN" --out "$STAGE/ticket.json"
```

On an existing controller branch append `--previous "$AUTHORIZED_TIP"`
to the second command. Store the printed controller SHA, ticket SHA and
record SHA separately. The first command only checks the format, local
compatibility and inert denials. Neither command contacts GitHub. Keep the
ticket record outside the checkout. The operator must independently review
the one-file overlay and arrange its authorized fast-forward on
`ci/proven-installed-controls`. No local job is an authenticated observation.

## What runs

The workflow uses one hosted Ubuntu x86-64 runner and one allowed attempt.
Only release metadata retrieval uses a read-only job token. Anonymous
download, authenticated public artifact comparison, offline Sigstore install
and full SDK remeasurement reuse the release import path. The installer and
the application run in separate offline environments. Each observation
phase enters a new private mount, PID and network namespace. The non-root
guest sees only loopback, the installed SDK, the independent observer,
minimal system utilities, writable scratch, two test projects and their
state. It never receives the checkout or a runner credential.

| Phase | Required evidence |
| --- | --- |
| `baseline` | Fresh `new sample`, MCP describe, `check`, `prove --strict`, `test`, `mutate`, `report --strict` and MCP read-report on the same publication. Development gets no verdict. |
| `missing`, `swapped` | Overlay only `/sdk/share/checker` with the program absent or replaced by an independently hashed executable. Each view must return `SDK_PIN` exit 3 for new, check, prove, strict report, MCP describe and MCP read-report. The named mismatch must be `share/checker/program`. Preserve the previous run. No new checker requests, activation, creation or publication. |
| `recovery` | Return to the unmodified installation. Read the prior result. For a second destination, lose a real affirmative authorize result at new, then a prove result and a strict result. Also lose an MCP display result. Each must return `CHECKER_REJECTED` exit 6 with the matching storage failure. Require fresh positive creation, proof, tests and mutations in the second destination, plus a clean describe, repeated strict decision and MCP read of the original project. |

Parser controls on both damaged views run `check --help --json` and
`check --strict --json`. Their expected results are HELP with exit 0 and
INVALID_ARGUMENT with exit 2. They exercise argument handling before SDK
discovery. They earn no credit as checker refusals. MCP discovery is also
outside the gate. The structured tool response controls the observation.

The operator-owned inotify observer in `tests/decision/loss.py` retains
affirmative stdout in `lost-stdout` before the host's final evidence check.
It changes no SDK or source bytes and injects no verifier result. A missed
window, foreign challenge, transport failure, unsound publication, extra
consumption, or stale response fails the exercise. Neither ptrace nor a
Python command wrapper is used by the installed application.

## Collect and replay the installed observation

Use the reviewed operator checkout, with Git objects for the signed SDK
revision, controller and ticket commit present locally. The reader needs
Python 3.12 and `/usr/bin/zstd`. Only collection needs authenticated
read access to GitHub Actions via `gh`. The reader uses Git and fixed
operator tools. It never runs code from the ZIP or reinstalls the SDK.

Run the following separately for each authorized release. Supply the
installed-controls workflow run and `installed` job IDs. Use the
`record` hash from `ticket.py` for `$TICKET_RECORD_SHA256`. The printed
`ticket` hash identifies the inner request. Keep the IDs and pins outside
the capture. All paths must be absolute, with fresh output directories
under a private parent.

```bash
set -euo pipefail
umask 077
D=toolchain/install-checks/decision
python3 -IBS "$D/test_installed.py" -v
python3 -IBS "$D/test_offline.py"
python3 -IBS "$D/installed.py" collect \
  --ticket "$STAGE/ticket.json" --ticket-sha256 "$TICKET_RECORD_SHA256" \
  --run "$RUN" --job "$JOB" --out "$STAGE/results"
(cd "$STAGE/results" && sha256sum --strict --quiet -c pins.sha256)
```

Check the externally reviewed assignment against the printed receipt.
Record `metadataSha256`, `zipSha256` and `pinsSha256` independently.
Retain the complete capture and the matching ticket. To verify again
offline, supply these original pins and a separate output location.

```bash
set -euo pipefail
umask 077
D=toolchain/install-checks/decision
CAPTURE="$STAGE/results"
printf '%s  %s\n' "$CAPTURE_PINS_SHA256" "$CAPTURE/pins.sha256" | sha256sum --strict -c -
(cd "$CAPTURE" && sha256sum --strict --quiet -c pins.sha256)
python3 -IBS "$D/installed.py" replay \
  --ticket "$STAGE/ticket.json" --ticket-sha256 "$TICKET_RECORD_SHA256" \
  --run "$RUN" --job "$JOB" --capture "$CAPTURE" \
  --metadata-sha256 "$METADATA_SHA256" --zip-sha256 "$ZIP_SHA256" \
  --out "$STAGE/replay"
for file in custody.json replay.json raw/checksums.txt; do
  cmp "$CAPTURE/$file" "$STAGE/replay/$file"
done
(cd "$STAGE/replay" && sha256sum --strict --quiet -c pins.sha256)
```

Collection checks the exact Git overlay, expected repository and actor,
workflow path, first attempt, hosted runner, step outcomes, job ID and
single artifact. It rechecks the run and artifact metadata after transfer.
Replay consumes only the separately pinned `observed.json` and
`original.zip` from the capture. It reconstructs the worker identity,
signed release references, view hashes, call order, exact CLI and MCP
streams, host effects, original checker transactions and publications.
The hosted installer verified the signature. Replay compares the recorded
verification with the independent ticket.

The ZIP is limited to 1 GiB. The reader hashes each member of the inner
archive, with a combined file limit of 32 GiB. It writes selected inert
records into private scratch under `$TMPDIR` and budgets 128 MiB for their
bytes and a per-file allowance. `raw/checksums.txt` preserves the worker
manifest. `inventory.json` includes the scratch estimate, which depends
on the reader version. `installed.json` identifies the mode, local reader
hashes and the installed observation only. A complete result requires
exit zero, `OBSERVED` and matching independent pins. A failure during
preflight, retrieval or observation can leave diagnostic records and a
nonzero exit. Preserve failed attempts. A partial set or `refusal.json`
cannot establish a successful observation.

## Evidence review

Authenticate the original GitHub run, attempt, job, reviewed controller,
workflow and raw artifact digest before extracting `installed-controls-1`
in an isolated directory. Inspect `installed-controls.tar.zst` for direct
relative members and use `sha256sum --strict --quiet -c checksums.txt`
inside the extracted root. Preserve the compressed file even on failure.

* `evidence/request.json`, `source.json`, `signed-release/`, `installed-*`,
  `before.json`, `after.json`, `roster.json` and `catalogue.json` identify
  the worker's public inputs, installation and damaged views.
* `evidence/<phase>/` contains the exact CLI arguments, MCP frames, raw
  streams, timings, responses, decisions and command-level effects.
  `guest-<phase>/` contains the separate process log and exit.
* `state/cache/proven/<key>/checker/requests/<id>/` contains session,
  invocation, identity map, byte query, response, process and disposition.
  Run receipts and strict observations are under
  `state/guest/<project>/out/<run>/`. Existing accepted receipts must
  remain unchanged. A lost result has no consuming receipt.
* `evidence/summary.json` records only the installed test scope. Require
  all phases, correct hashes and a successful worker. A missing summary
  or aborted upload has no positive interpretation. Keep partial evidence
  for diagnosis and authorize any replacement exercise separately.
