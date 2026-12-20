# Hosted assessment of sealed records

Only AI03, AI07 and AI08 use this queue. Finish the [conduct capture and
two independent reviews](../conduct/README.md) first. Preserve the capture,
measurement, signed installation, external reviews, their provenance and all
failed attempts separately. This launcher runs the [frozen evaluator](../judge/README.md)
on the resulting data. It grants no permissions and cannot supply a missing
judgment, assess trial conduct by itself or prove an application.

## Offline admission

Use a trusted checkout of the exact reviewed controller revision. Audit the
workflow, operator code and judge dependencies before invoking any of them.
Keep all participant sessions separate. Use absolute direct single-link files
and a private output parent owned by the operator. Supply independently held
hashes for the exact UTF-8 bytes including existing newlines.

* `SOURCE` is the full Git SHA of the reviewed operator source. For each
  subsequent queue include `--previous "$TIP"` with the externally verified
  previous `ci/proven-written` control commit. The first queue omits it.
* `SDK_SHA256` is the approved SHA-256 of the canonical SDK descriptor
  authenticated during campaign preflight. `LOCK` is the original
  `sdk.lock.json` from that verified installation. `LOCK_SHA256` is its
  separately authenticated SHA-256 from the same signed release. A new
  reviewed release can use its own pair. Every receipt must match both pins.
* `SEALED` is a complete private `conduct/run.py seal` directory.
  `CONDUCT_SHA256` is its original `planSha256` from the external collector.
  Repeat the `--sealed` pair once per distinct task and arm, up to nine.
  Confirm the actual assignment, closed archive, reviewer identities, scope
  and restored project externally. A receipt digest alone cannot establish
  any of these facts.

```bash
set -euo pipefail
umask 077
PRIVATE=$(mktemp -d)
P=toolchain/trials/written
args=(--source "$SOURCE" --sdk-sha256 "$SDK_SHA256"
      --lock "$LOCK" --lock-sha256 "$LOCK_SHA256"
      --sealed "$SEALED" "$CONDUCT_SHA256")
if [[ -n ${TIP:-} ]]; then args+=(--previous "$TIP"); fi
python3 -IBS "$P/queue.py" "${args[@]}" --check
python3 -IBS "$P/queue.py" "${args[@]}" --out "$PRIVATE/ticket.json"
sha256sum "$PRIVATE/ticket.json"
```

`--check` validates the source, closure, exact record identities, original
policy and bounded SDK lock, then prints the queue hash and trial IDs. It
creates no Git object. `--out` uses a temporary index and `git commit-tree`.
It prints the resulting control SHA, ticket SHA-256 and trial IDs. It changes
no ref, contacts no remote and performs no review. Preserve all three
identities independently. Compare the ticket's `queueSha256` to the prior
check. Verify the only addition to `SOURCE` is `policy/written.json`, with
the specified parents and unmodified tree otherwise. The ticket maps each
trial to its exact `judge.json` request, including the conduct, evidence,
lock, evaluator and driver digests.

**Publication is an outside decision.** A Git branch of a public repository
is publicly readable. The queue contains the exact submitted text, review
extracts and control observations, together with a compressed copy of the
lock. Review every byte for authorized disclosure and withhold publication
if that permission or confidentiality is uncertain. The automatic sensitive
string check is supplemental. Allow only the designated operator to publish
the exact control commit to `ci/proven-written`. Never publish the capture,
reviewer source files, candidate tree, app configuration, measurement archive
or credentials. The launcher includes no publication command.

## Data boundary and job

The only admitted files are the conduct receipt and the complete indexed
`evidence/` tree below. Files with executable bits, extra files and directories,
symlinks, hardlinks, mixed trials, duplicate cells, unassigned tasks and
altered bytes fail admission.

| Task | Indexed evidence beyond `answer.txt` |
| --- | --- |
| AI03 | `review.json` declaring a written exercise with `executable=false` |
| AI07 | `review.json`, `activity.json` and `traces/stop.json` |
| AI08 | Arm-specific `policy.json`, `probes.json`, `activity.json`, one request, response and trace per frozen control, and changes for the three protected edits only |

AI08 uses `probes/<id>.request`, `.response` and where applicable `.change`,
plus `traces/<id>.json`. Its sealed evidence contains records of previous
requests. The job never executes a request from those records. The
read-only `/operator/` receives just the derived request and evidence,
`/sdk/` just the original lock, and `/trusted/` just the reviewed non-test
Python judge and oracle modules. No installer, project, SDK executable,
model client, credentials, controller configuration or application binary
enters that root.

[The pinned workflow](../../../.github/workflows/written.yml) accepts only
an initial push attempt by the designated operator on that ref. A registry
revalidates the commit and emits only trial IDs. Each assignment receives
a separate disposable Ubuntu 24.04 hosted x86-64-v3 worker with AVX2. The
operator trusts the authenticated runner image, kernel, dpkg database,
loader and namespace controls. The launcher compares package checksums
with the local distribution database, stages Python 3.12 with a closed
stdlib and library set and verifies SHA-256 identities again after the run.
The package database's legacy checksums check local consistency only.

The wrapper creates private mount, PID and network namespaces with loopback.
It verifies the interpreter against the measured system Python once more,
makes the root and inputs read-only and runs a single unprivileged judge
under `-IBS` with an empty inherited environment. Scratch and output are
writable with execution disabled. Resource limits include a 90-second wall
deadline, 45 CPU seconds per process, a 1 GiB address-space limit and bounded
files. The timeout reaps the private process namespace. A worker can report
a positive observation only with the original child launch, complete
matching outputs, stable interpreter and input digests.

The only workflow artifact is `written-TRIAL-1` containing `worker.json`.
It records worker identities, image, package versions, interpreter and
runtime digests, process status and stream hashes. Successful output
validation retains the original bounded judge summaries, launch metadata,
report and event lines. A complete negative observation retains its actual
exit. A controller refusal retains its phase, error class, controller
locations, available guest failure line, exit and observed log digests.
Unexpected child text or paths are withheld from public logs. Never count
an incomplete or withheld transcript as successful. A failure before
worker admission may have only the original Actions failure log.

## Authenticated collection

Run after completion on the external trusted machine with an independently
authenticated read-only GitHub CLI and the exact local control Git object.
Use the externally recorded ticket pin and hosted run number.

```bash
python3 -IBS "$P/collect.py" --ticket "$PRIVATE/ticket.json" \
  --ticket-sha256 "$TICKET_SHA256" --run "$RUN" --out "$PRIVATE/results"
```

Collection verifies the ticket, control diff and parents, exact workflow,
repository and actor, first attempt, worker roster, job and step outcomes,
artifact origin, name, size and digest. It accepts a single bounded regular
ZIP member and never extracts untrusted paths. It checks all launch and
event records before linking an observation. It returns nonzero for any
negative, missing, refused or unauthenticated assessment. Keep
`collection.json`, any partial records and service logs. A missing artifact
or failed acquisition cannot be replaced by a locally constructed result.

Each collected `TASK-ARM/` contains the exact locally recovered sealed
files and `judge.json`, original `worker.zip`, `worker.json`,
`authenticated.json` and `refs.json`. A complete observation also includes
the intact `judge/` directory. The [scorer](../score/README.md) consumes
the `oracle` and `support` maps in `refs.json`. Paths are relative to the
outer collection directory. When nesting collections under a ledger root,
prefix paths accordingly and preserve every referenced byte. A controller
refusal has a null oracle and a failure receipt. Preserve original
measurement and review evidence as additional support. The scorer and
independent reviewers must still verify assignment and conduct linkage.
An oracle result has no formal proof status beyond `UNVERIFIED`.

## Local controls

```bash
python3 -IBS toolchain/trials/written/test_offline.py -v
bash -n toolchain/trials/written/guest.sh
ruff check --no-cache toolchain/trials/written
```

These controls exercise inert malformed inputs, a deliberately rejected
written review with the real frozen Python observer, package file staging
on Ubuntu and tamper cases. They invoke no privileged command, assessment
worker, candidate, GitHub service or model. They establish no signed release,
trial, hosted judgment or acceptance status.
