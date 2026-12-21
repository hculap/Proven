# Installed developer workflow observation

This is a release hold check for [the developer addendum](../../../docs/POC-DEVELOPER-SCOPE.md).
The original SDK installation, SI05 and strict release checks still apply.
The recorder cannot authorize a policy change or a release. The offline checks
do not launch a server, compiler, SDK or archived program.

## Inputs and operation

Use a fresh dedicated GitHub-hosted Ubuntu 24.04 x86-64-v3 machine. The
operator first authenticates the signed release, installs it, verifies its
manifest, runs the existing package checks, and prepares the same two
snapshot-specific grants as
[`measure.prepare`](../../../toolchain/install-checks/measure.py) without a
supplementary project. Use the original `toolchain/cli/hello-control.json`.
Set `SDK` to the direct installation directory, `CONTROLS` to the directory
containing exactly `plan.json`, `broken.json` and `restored.json`, and
`PLAN_SHA256` to the independently captured digest of `plan.json`. Set
`MANIFEST` and `MANIFEST_SHA256` from the external authenticated release.
The test does not obtain a root of trust from the project. An engineering
pilot staging a provisional CLI on older dependencies must be identified
separately. Never present that combination as a signed release observation.

Use disjoint absolute directories outside `/mnt`. Each suite needs a new
state directory containing just an empty `tmp` and a new empty result
directory. Choose `checks`, `dev`, `background`, `strict` or `all`.
The last runs the four suites in separate fresh namespaces and subdirectories.
From a reviewed, credential-free operator checkout run

```bash
umask 077
mkdir "$STATE" "$RESULT"
mkdir "$STATE/tmp"
bash tests/sdk/developer/guest.sh "$SDK" "$CONTROLS" "$STATE" "$RESULT" "$SUITE" "$PLAN_SHA256"
```

Save the actual exit and preserve the records on every outcome. The shell
uses the operator's namespace setup privilege only on the hosted runner.
It mounts SDK and controls read-only, enables only loopback, and runs an
unprivileged Python 3.12 recorder in the new root without an existing project,
home, application cache, credentials or checkout. Commands use an allowlisted
environment and the installed `/sdk/bin/proven` directly. Python stays on the
operator side. No tracer or code instrumentation is involved.

Before cleanup or after externally authenticating an exact restored capture,
run the read-only verifier from the same trusted checkout. Use the original
lock bytes when replaying without the installed SDK.

```bash
python3 -IBS tests/sdk/developer/audit.py \
  --state "$STATE" --out "$RESULT" --suite "$SUITE" \
  --controls "$CONTROLS" --plan-sha256 "$PLAN_SHA256" \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  --sdk-lock "$SDK/sdk.lock.json" > "$REPLAY_JSON"
```

Keep the replay outside the capture. Retain all of `RESULT`, `CONTROLS`,
the signed inputs, the workflow ledger and revision, the guest project
`STATE/guest/my-api` including `out/`, and private development cache state
under `STATE/controller` and `STATE/guest/cache/proven`. Keep private
operator records off the public report. Each acquisition must name an exact
online job and artifact digest. An incomplete capture or replay is a refusal.
Guest exit 0 is an observation awaiting replay, 5 is a measured budget
failure and 6 is an observation error. Setup failures can also exit elsewhere
with nonzero status. Replay returns 0 only for the requested suites with
complete matching records and no budget misses, 5 for measured overruns and
a different nonzero status for invalid evidence. All four suites and an
independent review are needed. Neither a partial selection nor an isolated
offline test can clear the hold.

## Cases and clocks

Each suite begins with `proven new my-api --json` and validates the exact
starter tree. The approved edit changes the greeting from `Hello, world!`
to `Hello, Proven!`. The separate one-function error in
`proofs/Lib.antt` must produce the specific open goal, source location,
facts, repair scope and matching raw verifier text. Repair reinstates the
original reviewed proof bytes. The unapproved negative control replaces only
the witness dependency with its starter version.

* **checks** runs a cold unfiltered `check --json` and a baseline
  `check --only initial --json`. A CLI-first edit and repair use that
  filter, then an MCP-first edit and repair use the unfiltered tool.
  Both interfaces observe both versions in each pair under the same exact
  grant. Each MCP client negotiates over fresh stdio, checks discovery and
  calls `proven_describe` and `proven_check`. Every warm request, warm
  command including startup and first edit/repair response is timed
  separately against the provisional 5 s budget. Preserve over-budget
  samples. Discovery, frames and full process durations remain separately
  attributable. These data supplement the original SI05 timing report.
* **dev** launches one `dev --json` with default watching. It requires
  a checked startup, automatic reload, explicit proof failure and recovery.
  The old listener must disappear. At each successful generation verify the
  actual child, executable identity and socket ownership, then capture
  `GET /hello` and `GET /openapi.json`. The latter must match the
  independent SDK reference. HTTP observations are tests.
* **background** uses `prove --background --json`,
  `prove --status JOB --json` and `prove --cancel JOB --json`.
  It observes the worker, a full initial success, a real broken trial,
  a successful repair, stale-dependency refusals, cancellation and a
  duplicate submission superseding a still-active job. Repeat terminal
  denials after the replacement finishes. A failed trial, stopped job
  or previous proof cannot supply a new publication.
* **strict** runs `build --strict --json` twice on the same inputs,
  on the broken proof, after repair and on the stale dependency. Equal ELF
  digests do not excuse replayed action IDs or checker challenges.

`events.jsonl` binds argv, environment, ordered edits, source digests,
monotonic clocks and exact frame hashes. `measured.json` and
`session.json` index process, diagnostic, cache and run evidence.
Replay follows every prescribed operation in order. It reads the operator
[`ledger`](../../../toolchain/install-checks/ledger.py) and
[`proofs`](../../../toolchain/install-checks/proofs.py) helpers to check
the generated closure, uncached proof and publication actions, checker
transcripts, full verdict and ELF against the observed run. Diagnostic
AnTT cache reuse never supplies that result. Keep the private operator
capture and final external review separate from the SDK and application.

## Offline controls

```bash
python3 -IBS tests/sdk/developer/test_offline.py -v
bash -n tests/sdk/developer/guest.sh
ruff check --no-cache tests/sdk/developer
ruff format --check --no-cache tests/sdk/developer
```
