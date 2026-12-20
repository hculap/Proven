# Observing the required check for AG05

This supplemental workflow has only read permissions. It never gives any
commit a status. The actual decision is [the protected workflow](../../.github/workflows/qualification.yml).
Its operator admits one immutable Git tree and its finish job owns the
external check. Keep its artifacts and terminal states even when it fails.

The observer covers the CI consumer in [AG05](../../docs/POC-AGENT-SCOPE.md)
and [the consumer test proposal](../../tests/decision/consumers.md). It
replays the production Python readers and publisher on real archived bytes.
The Rust subprocess experiments, both MCP clients, theorem binding, native
release and public release have separate owners and evidence. This replay
does not exercise the transport at runtime or reprove any theorem.

## Public observations and source selection

[attempts.json](attempts.json) selects exactly one expected successful
qualification and one disposable refusal. Each expected conclusion is a
requirement to verify against GitHub, never an assertion of success.
[identity.py](identity.py) authenticates Git admission, every tracked source,
the pre-existing GitHub status and the exact consumer code. The recorded
starts are public projections captured while the checks were in progress.
Use a full Git checkout containing the control commits. For a newly reviewed
qualification, retain every previous attempt and add a fresh named entry,
start file and expected job ID in a reviewed observer commit. Change the
primary selector explicitly. Never choose a latest successful run, alter a
submitted checkout, or synthesize the earlier state from a final check.
Capture the start while the matching check is live.

```bash
gh api "repos/hculap/Proven/check-runs/$CHECK_ID" |
  jq -ceS 'select(.status=="in_progress" and .conclusion==null) |
  {id,app:{id:.app.id},external_id,head_sha,status,details_url,name,conclusion,started_at}' \
  >"toolchain/decision_ci/$LABEL-begin.json"
sha256sum "toolchain/decision_ci/$LABEL-begin.json"
```

The original [disposable run](https://github.com/hculap/Proven/actions/runs/50604360626/attempts/1)
used the sole field change in the checker lock on the detached child
`fdd9f10ed3f305131453bb494755eadb11a93f94` of
`b74b54673819aca898c15fd008427fe68ecacf2f`. Its replacement digest names the
actual CLI in [the separate signed SDK qualification](../../docs/evidence/sdk-r4/qualification.json).
Its baseline was admitted specifically to test the subsequent checker
import. The original controller and the CLI executable were unchanged.
This is distinct from granting an application permission to change trusted
files. The substituted lock caused `wrong verdict` inside the importer's
full provenance replay. The cleanup step also failed after setup stopped.
[The separate terminal check](negative-final.json) is on the detached child.
The observer requires the intended failure, skipped execution and independent
final refusal. It also retains the cleanup failure. Never merge, distribute,
sign, or grant a trial against that disposable child.

To repeat a paired refusal, the operator uses the reviewed `ticket.overlay`
plumbing to create a detached child of the reviewed base, changing only
`toolchain/cycle/acceptance.lock.json` at `programSha256` to the same
independently pinned CLI digest. Inspect the complete diff and require the
original workflow, publish job and all source files unchanged. Use
`python3 -IB toolchain/ci/ticket.py --baseline "$CHILD" --previous "$PREVIOUS" --inspection "$INSPECTION"`
where the previous SHA is the current protected controller. The inspection
must explain the negative purpose and expected cause. Review the resulting
controller and submit it on the existing `ci/proven-acceptance` ref through
the ordinary authorized operator procedure. Only the child is the check
target. Capture its real start, terminal projection, job IDs and artifact
identities. Keep the two controllers, admissions and check IDs disjoint.
If the original negative is used across revisions, the observer requires
the same workflow, checker lock, import, grant, admission and publisher
boundaries. It reports the actual negative base separately.

## Invocation

Run the non-publishing tests and optional independent refusal observation
locally. Each `--out` must be new. Only the second command needs read-only
GitHub access.

```bash
python3 -IBS toolchain/decision_ci/test_offline.py
python3 -IBS toolchain/decision_ci/acquire.py --negative-only --out "$SCRATCH/denial"
```

After both required checks reach their expected conclusions, the authorized
operator can submit the reviewed observer SHA by a normal fast-forward.
It must contain [the separate read-only workflow](../../.github/workflows/decision-ci.yml)
and its exact selected observations.

```bash
git push origin "$OBSERVER:refs/heads/ci/proven-decision-checks"
```

The hosted job reauthenticates the original checker evidence, both
qualification ZIPs, external checks and effective required status. It
decodes archives only after transport verification. Only regular, unique,
manifest-covered files are allowed. The checkout and acquired evidence
are read-only in the credential-free loopback guest. Only disposable
copies at the original absolute paths are mutable. No application binary,
checker, candidate script or archived executable runs during the replay.
An audit hook prohibits child processes after the trusted Zstandard stream.
The finish callback is in memory only. Its positive and negative replays
must produce the two actually observed check payloads. Extra faults are
intercepted before a status could be written. The original archives and
running status of other jobs remain untouched.

Collect only the small supplemental artifact using an authenticated
read-only operator credential that can see the absence of bypass actors.
The local collector enforces limits of 32 MiB for each transport file and
64 MiB total decompressed records. It consults the original GitHub metadata
and job logs without reacquiring the large qualification packages.

```bash
python3 -IBS toolchain/decision_ci/collect.py \
  --control "$OBSERVER" --run "$RUN" --out "$SCRATCH/decision-ci-$RUN"
```

## Evidence and limits

Keep `authenticated.json`, `artifact.zip`, `decision-ci.tar.zst`,
`payload/checksums.txt` and `payload/record`. The observer records the
exact role bindings, protected job IDs, admitted files, original log
digests, checker receipt identities, per-session scopes, actual response
lines and all file digests. The original protected qualification archive
retains complete raw traces and the protected ledger of measured file hashes.
The checker lock leads independently to its original verdict, executable,
theorem inputs and action evidence. A failed supplemental job is diagnostic
only. Retain its logs and available files.

[collect.expected](collect.py) enumerates 61 mandatory file controls.
Each records distinct observer call IDs for a positive, fault and restored
positive. These IDs do not count as new checker invocations. The two
positive results must agree and full input inventories must be identical
before and after the suite.

| Boundary | What is measured |
| --- | --- |
| `prepare.checker` and `probe.admission` | Real absent and substituted files, exchanged executable and binding, and a different actual ticket. The hosted disposable adds the genuine external import refusal. |
| `probe.review_report` | Grant, command, status, protected ledger and primary bytes. A missing `report.json` fails at that exact read before ledger comparison. The observer checks the single missing entry against the original ledger independently. The 32 ledger refusals provide provenance evidence only. No recalculated ledger is offered to the production consumer. |
| `records.strict` | The following direct consumer sees an original report and strict result with a fixed external record digest. Missing or substituted receipt, response, session input, stage, challenge, link and pin must fail independently of the enclosing file ledger. |
| `publish.execute` and `qualification.validate_check` | Real external publisher results, nine isolated prerequisite faults and three exchanged digest references. The writer trusts the protected job's values. Their binding to measured bytes is tested separately by the downstream check reader. |

This assumes authentic GitHub records and runner isolation, the independently
reviewed operator revision and policy, correct compiler and host adapter,
immutable control and lock inputs, standard digest identity and a trustworthy
kernel and filesystem. It makes no claim about arbitrary shell access,
participant behavior or formal verification of Python or GitHub.
