# Prepared decision receipt audit

[AG05](../../docs/POC-AGENT-SCOPE.md) requires actual success, refusal on
removal, substitution or result loss, and restoration at each acceptance
path. This observer replays the archived CLI and MCP evidence as data. It
does not run a checker, application, downloaded program, build or client.
It imports neither the product nor the capture controller.

A `MATCH` here covers **tested integration in the prepared host only**.
The scope string is `PREPARED_CONSUMERS_ONLY`. The [private decision
protocol](README.md), [consumer matrix](consumers.md), native AnTT
obligations, B15 and external protected CI, installed SDK and release
adjudication all need their own evidence. The two stdio transports here
are exercised by one observer. They do not prove the independent client
criterion of AG01. This audit cannot approve a source revision, authorize
an operator, attest the runner or decide release.

## Inputs and commands

Use a trusted checkout containing every selected Git commit and the
reviewed auditor. The Linux reader uses Python 3.12 with the standard
library, `/usr/bin/git` and `/usr/bin/zstd`. Run offline with direct, regular
files in an immutable input area. Select run, revision and SHA-256 pins
from independent acquisition records. Hashing untrusted files on arrival
does not authenticate them.

The following calibration uses the original proof job 156158419801 from
GitHub run 50608239766, first attempt. The pins are for this one group.
Its capture document and original GitHub API observation are next to the
archive. The optional `--out` path must be new.

```sh
d=out/input/ci/decision/reviews/50608239766-cli-proof
revision=e3e2d4ef1c64905306d41a75a3599aa48f7998e1
archive=636eb688b74b5db3a18f015c1855a5565ee298864d02203341ecf1279338a8f5
capture=8fd5402815a034d3a4180e66b8b2569110c418f604af34c757c115e467c2aeb0
python3 -IBS tests/decision/audit.py \
  --archive "$d/decision.tar.zst" --sha256 "$archive" \
  --group cli-proof --revision "$revision" --run-id gh-50608239766-1 \
  --capture "$d/capture.json" --capture-sha256 "$capture"
```

Omitting **both** capture options limits the observation to a raw archive
with an externally supplied identity. This emits `hosted: null`. A hosted
index requires both. Every hosted observation binds the independently
pinned `capture.json` to `observed.json`, the intended repository, owner,
branch, push, first attempt, selected job, observation and retention
steps, Ubuntu label, workflow bytes from the selected commit, artifact
ID, ZIP digest, time range and inner archive digest. Other jobs can
still be outstanding at acquisition. A failed job earns no credit even
if the attempted checks appear complete. Authentication of the GitHub
API and extraction of the ZIP member remain the collector's job.

The single-group result uses `proven.decision.audit.v1`. Its `calls` link
each actual operation and prerequisite to the raw record, invocation,
run, client and ordered checker request IDs. `coverage` includes the
operator pin, source profile, visible outputs, terminal retention digest
and ordered fault sequence of each subject. `counts.positive` includes
restorations. `counts.consumed` includes actual successful prerequisite
gates and the authorized prefix of later refused commands. A lost
response is never counted as consumed. A matching group exits 0. A
refusal exits 1 with a structured reason. Invalid arguments exit 2.
Use a fresh output location for each run.

## Combined hosted index

Create a separately reviewed `index.json` alongside the capture
directories, with one entry per group below. Each relative path ends
in `/capture.json`, with adjacent `observed.json` and `decision.tar.zst`.
The top-level revision selects the exact covered product files. Each
group carries its actual observed revision. This deliberately incomplete
example must refuse the missing groups.

```json
{
  "format": "proven.decision.index.v1",
  "revision": "f6262ee84d20b29a827620f1e7509aca6cc1e0a3",
  "groups": {
    "cli-proof": {
      "revision": "e3e2d4ef1c64905306d41a75a3599aa48f7998e1",
      "runId": "gh-50608239766-1",
      "capture": "50608239766-cli-proof/capture.json",
      "captureSha256": "8fd5402815a034d3a4180e66b8b2569110c418f604af34c757c115e467c2aeb0",
      "archiveSha256": "636eb688b74b5db3a18f015c1855a5565ee298864d02203341ecf1279338a8f5"
    }
  }
}
```

```sh
python3 -IBS tests/decision/audit.py \
  --index "$REVIEWED_INDEX" --index-sha256 "$REVIEWED_INDEX_SHA256" \
  --out "$NEW_OUTPUT"
```

The `proven.decision.matrix.v1` document preserves per-group findings and
the aggregate `conflicts` and `differences`. It replays every indexed
archive from the raw bytes, with no trust in prior group decisions.
Absent, failed, malformed, skipped, repeated or conflicting evidence
prevents an overall `MATCH`. An individual raw `MATCH` can still conflict
with the selected product. A missing group remains visible as `MISSING`.
There is no partial score. Keep rejected assessments and earlier attempts
separately, including the original SHA-256 and reason for each.

Different observed revisions require equality of the complete
`productFiles` mapping and identical measured CLI executable hashes.
The mapping records paths, Git modes and raw SHA-256 values for the
Rust host, runtime, framework, acceptance program, prepared Hello and
inventory sources, trusted inputs, build rules, pinned tools, validators,
schemas and support paths selected in `audit.py::product`. Its digest uses
compact sorted-key UTF-8 JSON with no trailing newline. The auditor also
compares **all** checked-out source bytes against each capture's own Git
revision and checks controller and executable identities locally to that
run. The set of measured application source files is independent of
job scheduling. Different observer or workflow versions still require
separate review before trusting the index. Matching covered product
files cannot authorize changes outside that set. Jobs, artifacts, checker
challenges, invocation IDs and application runs must be distinct across
groups. There is no cross-group replay exception.


## Required paths

The table transcribes the independent schedule in `audit.py::PLAN`,
`GATES`, `losses` and `roster`. It follows
[the acceptance stages](../../acceptance/README.md) and the
[host consumers](../../tools/proven/src/host/). A is an authorization,
D an observation, P an artifact decision and S a strict standalone
decision. The sequence gives the expected **order of successful
checker use** on one command. A repeated letter entails separately
observed decisions.

| Required groups | Operations and ordered stages |
| --- | --- |
| `cli-inputs` | `new` A, `openapi` AA, `openapi --check` AA, `check` AA |
| `cli-proof` | `prove`, `prove --strict` and `build` each AAP |
| `cli-dev` | Fresh `dev` AAP, existing checked program P |
| `cli-actions` | `test` PAAP, `mutate` PAAPAAAA |
| `cli-decision` | Working `report` D, `report --strict` PS |
| `modern-observations`, `legacy-observations` | `describe`, `contracts`, `goals`, `explain`, `report` each D |
| `modern-writes`, `legacy-writes` | `check` AA, `prove` AAP, `test` PAAP, `mutate` PAAPAAAA |
| `cli-late`, `modern-late`, `legacy-late` | Repeat `test` and `mutate` with later ordinals only |

Each primary subject requires a positive, missing checker, substituted
real image, result losses and restored positive. The checker is removed
or replaced **before** the command starts. These two preflight controls
do not by themselves distinguish later gates of the same kind.
For `test` and `mutate` the primary subject loses the first P and first A.
A late subject also requires its own opening and closing positive and
fresh prerequisites before every operation. It loses A2 and P2 for
`test`, then A2 through A6 and P2 for `mutate`. There may be legitimate
earlier receipts on a denied path. The exact prefix must match and no
later grant, publication or successful result may appear.

A successful `dev` creates a latest marker. The missing and substituted
preflight controls consequently have a prior deployment. Cold result
losses for A1, A2 and P1 each use an isolated subject with a separate
successful startup after the fault. The existing-program subject also
checks P1. This matrix cannot establish separate cold missing or cold
substitution behavior. A positive server requires the recorded running
ELF and exact raw loopback Hello response.

The two stdio revisions require their own negotiation, catalog, request,
reply ID and error signal, and matching structured and textual content.
A broken checker may block startup. After a successful startup, a
denied tool must not produce an accepted answer. A successful
`proven_explain` is a read of an earlier open proof. The command exits
0 and must preserve the historic exit 4 diagnostic and actual reserve
balance witness, including the compiler's error log. A diagnostic check
has no executable proof credit.

## Replay and trust boundaries

* The observer parses a GNU tar stream without materializing members on
  disk. It rejects duplicate, unsafe, special and unlisted entries,
  malformed JSON, duplicate keys and unrelated manifests. It verifies
  the compressed pin before and after the read. Limits in
  `audit.py::Archive` include a 128 MiB zstd window, 125,000 tar headers,
  64 GiB of member data, 16 MiB per selected metadata record and 192 MiB
  retained metadata per capture. Large unused logs and binaries are
  digested in blocks. Production spawn logs are reduced one at a time.
* The app grant, relevant files, generated closure, operation labels,
  graph, roles, permissions, authorization identity, baseline, live
  scope, challenge, exact numeric request, positive response and
  consumed or refused checker record must agree. The external checker
  build is pinned to [the accepted program
  lock](../../toolchain/cycle/acceptance.lock.json). The observer
  reconstructs the expected frame from typed identities. This does
  not reprove checker soundness.
* A lost result has to be the genuine affirmative bytes for that
  request, moved to `lost-stdout` with a storage refusal, exact loss
  timing and the original reservation preserved. A crash, timeout,
  file error, unrelated diagnostic or another request cannot stand in
  for that refusal. Actual process, metadata, observations and before
  and after digests must match. Every accepted receipt retained in an
  application run must be an identical copy of the authoritative bytes.
* A proved artifact requires matching source and declaration, binding,
  actual application and runtime actions, event identity, successful
  compiler execution, output hashes, raw verdict and publish spawns,
  and equality with the returned ELF. Unit builds must identify their
  original program and successful recorded suites. Independent role
  hashes are reconstructed from the protected roster, evidence files,
  control classifications and live transcript. A strict standalone
  decision requires its exact response, quickstart and mutation
  roles. The syntax and deadline controls confer no semantic kill.
* A refusal must be visible with the intended diagnosis and no
  unauthorized positive, report, ready event or result. JSON and
  Markdown report status and the recorded denial must agree.
  Preservation checks cover earlier consumed records and observable
  side effects in the authenticated captures. This cannot exclude
  actions an unauthorized producing controller deliberately omitted
  from its logs.
* Assumptions include independent source and controller review, truthful
  hosted API snapshots, raw artifact acquisition, effective runner,
  process and filesystem isolation, trustworthy clocks and kernel,
  SHA-256 identity, intact Git objects and toolchain locks, compiler
  and AnTT soundness, the Rust adapter and external CI controls. The
  recorded `checked=off` command line is never sufficient evidence
  of either proof or publication.

## Controls on the auditor

The following unit command exercises parser safety, ordered scheduling,
wrong dispositions, RPC mismatches, proof-to-program records and
cross-group conflicts on inert data. The optional calibration uses
the same proof archive variables from the first example. It copies
selected records in memory, updates manifest commitments, requires
each forged observation to fail for its stated reason, then verifies
the unchanged original again.

```sh
python3 -IBS tests/decision/test_audit.py -v
python3 -IBS tests/decision/test_audit.py --calibration \
  --archive "$d/decision.tar.zst" --sha256 "$archive" \
  --revision "$revision" --run-id gh-50608239766-1
```

As a distinct negative calibration, run 50606060350 retained an
incomplete `cli-inputs` capture. With the original archive at
`$FAILED_INPUTS`, the following must exit 1 and report the incomplete
case. The old attempt remains a failure regardless of later captures.

```sh
python3 -IBS tests/decision/audit.py \
  --archive "$FAILED_INPUTS" \
  --sha256 d2b4be0f7a707ff177576dad571e23b5465977f43518245c3d955efcec4f8c65 \
  --group cli-inputs --revision 5d517aa54c14120843c826ce34f74271f4f1ea75 \
  --run-id gh-50606060350-1
```
