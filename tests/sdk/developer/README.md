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
under `STATE/controller` and `STATE/guest/cache/proven`. For every
suite include finalized `checker/requests/NUMBER/` records with their
seven raw siblings. For background retain the six terminal `background/JOB.json` files
with a null launch challenge. Use the operator's
[`closed.py`](../../../toolchain/developer/closed.py) selection. Omit
pending requests and mutable state. Keep private operator records off the
public report. Each acquisition must name an exact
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
* **dev** launches one `dev --json` with default watching. Every accepted
  edit must first show a preview that is labelled as unverified and names no
  run, proof or checked executable. The full proof then has to replace it at
  startup and on reload. A broken proof is reported while its preview stays
  up. An edit without a review keeps its preview, gets the notice
  `UNREVIEWED` and opens no run. The old listener
  must disappear on every edit. For each program verify the actual child,
  executable identity and socket ownership, then capture `GET /hello` and
  `GET /openapi.json`. The latter must match the independent SDK reference.
  HTTP observations are tests.

  An edit and the final signal arrive while a proof is running. Each one
  must stop that proof together with the tools it had started, and its run
  must hold no result. The host seals only a run that matches the project.
  An edit therefore leaves the command record, and a `state.json` with
  `INPUT_DRIFT` or `CANCELLED` only if the old source returned before the
  host was done. The run that the signal stopped is always sealed as
  cancelled. Another edit follows its predecessor's preview at once, while
  the proof still reads the SDK. That proof must leave no run. Neither a
  process nor a working directory may outlive the session.

  The clock for a preview runs from the save to the first response of the
  process that the event names. Each preview except the first is held to the
  3 s limit of the [preview scope](../../../docs/POC-PREVIEW-SCOPE.md).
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

## What replay verifies

The checker order is generate then check for diagnostics, generate then
build for strict compilation and each dev generation, and submit, generate,
check then build for background proofs. A successful strict compilation
also needs its own publication decision. The broken background proof ends
at check. Stopped jobs may have only the ordered prefix seen before the
stop. Even steps sharing an input digest require distinct command bindings.
If cancellation or supersession precedes the worker's claim, only the
submission may exist. Its complete source-only input map and one consumed
submit receipt must match the independent policy. No worker invocation,
generated tree, trial or publication gets credit. A claimed worker must
also have the expected source snapshot.
Replay computes the SDK or grant digest, source-only map, generated map,
caller, rights, reviewed nodes and expected control action from the original
inputs. It uses the independent [decision reader](../../decision/audit.py)
to bind the checker role logs to actual compiler actions and executed bytes.
The installed `new` and MCP `describe` calls also require their own private
checker transcripts. Each suite records a count and digest of the complete
request map. It rejects missing or extra records.

Each background status and cancel must match its own checker process,
terminal record, source and response interval. Only the current proved job
may advertise an active publication during this scenario. A stale refusal
before the host builds its normal reply can lack the invocation ID. In that
case the reader reports the caller preimage as unavailable, checks the
negative authority response against both input maps and the raw checker
request, and awards no positive decision.
On the guest the audit also checks the empty ledger lock and the exact
head pointer to the replacement job. The sealed archive omits both.
Neither pointer nor lock contributes to a proof or to the replay bytes.

A development proof that an edit stopped usually has no sealed state. Replay
therefore rebuilds its input map from the reviewed source and the generated
tree of the run and compares it with the digest in the command record. It
requires the granted generator and build steps, no publication step and no
program, verdict or engine receipt. Every such run must belong to exactly
one generation by its source and its time. Every stopped generation must
have a run, except the one that was replaced while its proof still read the
SDK. The run that the final signal stopped is sealed. A sealed state must
equal the rebuilt one.

A preview has no run. Replay takes the digest of each preview program from
its event and requires that no file under `out/` and no checker request
holds that program or names its digest. The result lists these digests and
the preview times apart from the proofs.

On the edit and repair the reader compares the emitted proof with the
one changed answer in `proofs/Lib.antt`. It requires invalidation of the
authored proof and the generated theorem, a distinct earlier hit with the
same cache bytes, and the final native trace naming the answer as the
dependency. Compare the filtered CLI pair, the unfiltered check repair and
the unfiltered background pair. The first unfiltered MCP error also
changes the filter, which can independently alter theorem text. Check the
identities and invalidations there but omit causal attribution.

On repair, the prior check must have rejected the same one-hole proof.
The native checker reports one refused declaration before checking whether
the source changed (`antt-elab/src/session/checking.rs`). The observer
requires this exact repair reason and the named consumer. It records
individual group decisions separately. A re-elaborated module can reuse
an older valid group on exact restoration. Its module files still count
as invalidated. This evidence does not imply fresh checks of every group.

Cold launchers must use the exact SDK contract bytes from its pinned
upstream cache, plus the outputs of the two uncached local runtime
actions. Warm launches retain those pins. Replay hashes all final launcher,
runfile and theorem cache bytes independent of any local metadata index.
The expected library names follow the pinned Rattle sources
`compiler/proving/goals/src/library.rt`,
`compiler/proving/prover/src/theorem.rt` and
`compiler/antt-facade/src/{library,project}.rs`. AnTT's lazy loader can
bring in items from lower modules, so the first counter in a lazy load can
exceed the second. See `antt-elab/src/session/files.rs` and
`antt-elab/src/artifact.rs`, function `open_by_need`. Hitting or
rebuilding a module in this stream is diagnostic evidence only.

## Offline controls

```bash
python3 -IBS tests/sdk/developer/test_offline.py -v
bash -n tests/sdk/developer/guest.sh
ruff check --no-cache tests/sdk/developer
ruff format --check --no-cache tests/sdk/developer
```
