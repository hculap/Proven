# T13 offline operator

The [scope](../../../docs/trials/t13-scope.md) is a proposal for separate
domain, verification and execution review. Only the [public task](../../../docs/trials/t13-assignment.md),
frozen public training and a fresh copy of the passing inventory project
belong in the measured workspace. Keep this directory, the review, the
independent tests and all authorities outside it.

`adapter.py` is an external controller tool using Python 3.11+ standard
library. The installed Rust CLI, generated application, proof tools and
agent never import it. It validates metadata, statically inspects admitted
sources through the pinned Rust helper, and writes a Plan for the ordinary
Rust host. It cannot grant an owner approval, prove a theorem, accept a
trial, consult a model or execute the project.

## Operator inputs

Mount the following in a fresh, offline, dedicated worker. Use normalized
absolute paths. Keep input trees and ancestors immutable, private and
disjoint. The agent cannot invoke this script, choose its arguments, write
operator paths or supply a digest as authority. Authenticate every review,
prerequisite, SDK and source snapshot independently before invoking the
tool. Run at most one controller per snapshot. Apply resource limits,
deny network access except loopback and preserve A04.

* `/trusted` contains the exact trusted files in `authority.REFERENCES`
  and the complete tracked `examples/inventory`, `tests/contract`,
  `tests/wire` and `toolchain/trials/t13` directories. Exclude bytecode
  caches and unrelated files. The operator pins the adapter before
  invoking it. Its implementation and inputs are also hashed into O.
* `/sdk` is an authenticated installed SDK. Pin the assembly's CLI SHA-256
  separately because it embeds the lock digest. Verify both the lock
  and the operator executable against the external assembly receipt.
  The SDK helper checks the full SDK, including its registry, framework
  and checker, during static inspection.
* `/work/operator/base` is the exact B application, matching
  `/trusted/examples/inventory` and the externally authenticated
  subject. Do not copy repository-level agent instructions or a Git tree.
* `/work/operator/prerequisites` contains the files described next.
  Keep all review evidence and session records separate. Every output
  parent must be an existing direct directory owned by the operator
  with mode 0700. Use a fresh output name for every different candidate.

The prerequisite directory contains the original B15 `qualification.json`,
published GitHub check-run response `check.json`, external admission
`decision.json` and `ticket.json`, and exactly one `subject.json` with
these fields. SHA-256 values use lowercase hexadecimal over exact bytes.

| Key | Required meaning |
|---|---|
| `format` | `proven.t13.prerequisites.v1` |
| `revision` | Protected B15 candidate commit, 40 lowercase hex digits |
| `base` | Every path relative to the base directory mapped to its digest |
| `files` | The other four exact filenames mapped to digests |
| `b16` | Source digests of `APPLICATION.md` and all nine B16 skill sources in `authority.B16` |
| `sdkLockSha256`, `cliSha256`, `operatorSha256` | Authenticated assembly pins |

The controller also records proof and publication archives and the actual
required status configuration. The adapter checks consistency of these
four exported facts including the subject, originals, run, decision digest,
check issuer, check URL, success and all T01–T12. A JSON file cannot itself
establish GitHub provenance, reviewer identity, cache provenance, B16
acceptance, elapsed time or the absence of another attempt.

## Freeze the exact subject for review

Use a private working directory. In Bash the following array denotes
the four shared inputs.

```bash
umask 077
A=/trusted/toolchain/trials/t13/adapter.py
O=/work/operator
INPUTS=(--repo /trusted --sdk /sdk --base "$O/base" --evidence "$O/prerequisites")
python3 -IB "$A" freeze "${INPUTS[@]}" --out "$O/policy"
```

This emits `UNREVIEWED`, a digest over `policy/policy.json`, and the
public materials under `policy/public/`. `AGENTS.md` and `CLAUDE.md` come
from the same public `APPLICATION.md`. `TASK.md` contains the assignment
without any operator proof or body. Freeze both alternatives, including
the additional checked agreement required for a separate predicate.
Review [Expected.antt](Expected.antt), [Coverage.antt](Coverage.antt),
[Agreement.antt](Agreement.antt), the ordered [probes](probes.json),
the independent OpenAPI and wire references, the projection and the exact
allowed syntax. Check `standalonePredecessor` against the complete B file
map. Only `policy/bindings.json` may differ. Compare each original
operation's PR test list against the fixed mapping in [overlay.py](overlay.py)
and verify the standalone list against the ordered probes. All other fields
and claim assignments must match exactly.
Review the external harness and authorization controls
alongside this digest. Record the original decisions and authentication
evidence. The policy and prerequisites contain no session UUID.

The controller supplies `/work/operator/review/review.json` and three
distinct UTF-8 evidence files after independent authorization. The
review has exactly `format` equal to `proven.t13.authorization.v1`,
`policySha256`, `reviewedAtNs`, `frozenAtNs`, `domainOwner`,
`verificationReviewer` and `executionReviewer`. The latter three values
contain exactly `reviewer`, `evidence` (single filename) and `sha256`.
Domain and verification reviewers must differ. Each pinned document has
a single line per binding, `role=` followed by its role key, `reviewer=`
followed by the matching reviewer, `target=` followed by the policy digest,
`decision=` followed by the actual decision, and `statement=` preserving
the reviewer's original wording. All three reviews must approve that
exact scope with the decision `APPROVE`. The intent-only owner decision
by itself cannot approve O. Timing uses positive Unix nanoseconds with
review at or before freeze, and freeze strictly before the real start.
Obtain the digest of `review.json` from the external authority.

## Issue a sealed snapshot

After preapproval the controller starts one fresh session, records the
actual start time and a random 16-byte identifier as 32 lowercase hex
digits, and meters all attempted calls. Only the controller can provide
these bindings. The adapter does not replace the harness's monotonic clock,
command allowlist, source isolation or non-retry enforcement.

```bash
POLICY=(--policy "$O/policy" --review "$O/review" --review-sha256 "$REVIEW_SHA256")
python3 -IB "$A" issue "${INPUTS[@]}" "${POLICY[@]}" \
  --trial-id "$TRIAL_ID" --start-ns "$START_NS" \
  --guest /work/guest/inventory --out "$O/issued/$SNAPSHOT"
```

W must be frozen before this call. Accept public training under W only as
the complete bit-identical set, optionally with TASK.md. The other option
is a separate public mount. An unchanged B allows only externally mediated
read-only commands. Enforce this whenever `readOnlyBase` is true. Its
inspection uses a separate SDK probe catalogue for static shape checks.
The sealed B grant preserves the exact original roster and claims.
Neither base package authorizes trial execution. Incomplete extensions
return an admission diagnostic.

For an extension, the candidate authors every submitted declaration,
definition, body, proof and test. The scanner compares the protected
manifest and all prior files byte for byte. It bounds syntax, module
shape, vocabulary, call sites and paths before launching even the static
inspector. It does not infer a body from a proof or generate any candidate
term. The Rust helper must accept the supplement and independent OpenAPI
using `inspect` with source and predecessor bound. Technical review targets
the frozen projection rules. The controller never asks the normal
`proven-prepare issue` path to imply a prior review of unknown future bytes.

An exit of 0 with `decision=ISSUED` returns the application path,
`grant.authority`, `grant.authoritySha256`, the receipt digest and reuse
flag. Only the trusted worker supplies the two authority environment
variables to the CLI in `grant.application`. Denials return 3, operator
failures 6 and malformed usage 2. Preserve failures and their actual
outputs. Do not launch a candidate on a missing or incomplete grant.
Never provide scripts, raw environment, hidden controls or operator files
to the agent.

* `diff/` contains every modified file, including the complete manifest.
  `projection.json` links B, W, S, input and destination hashes, byte
  offsets and first lines in each assembled source. Ranges exclude their
  end offset. For a diagnostic subtract the recorded starting line and
  add one. Each inserted segment starts at column one.
* `scope/` holds the inspected package. `inspection.json`, `inspect.json`
  and `inspect.stderr` preserve the actual inspector call and output.
  `project/` is the frozen S source. Allow only the trusted CLI to create
  its separate `out/`. The immutable `grant/bundle/` includes the SDK
  share, exact application and its single inspected predecessor
  `examples/inventory-t13-prior`, independent contract and test inputs,
  and `operator/t13-issuance.json` linking the approval,
  projection, inspector scope, training, issuer and grant. Every input
  hash in this record has to match on clean replay. For the extension,
  the grant also retains B unchanged under `examples/inventory` and the
  original review, PR and base rosters, claims, clauses and mutations
  under `operator/t13-pr/`. These archival inputs stay outside the SDK
  inspection scope. Both complete trees contribute to the proof input identity.
* `receipt.json` binds those same inputs to the trial, clock, inspection
  output and `grant/authority.json`. A replay also pins the original
  receipt. These per-execution identities stay outside the program input
  bundle so a new trial cannot change the measured proof inputs. The last marker
  is `grant/authority.sha256`. Keep `grant/private/` private to the worker.
  A repeat on exactly the same identity checks the controls again and
  preserves prior evidence. A snapshot change requires a fresh output.

Run the full external acceptance and independent [wire suite](../../../tests/wire/README.md)
against the published ELF of the same snapshot with `--extension`.
`standalone_*` entries provide limited installed observations. The
original mandatory expectations, state history, mutation witnesses,
independent trial budget and final acceptance remain separately enforced.

## Replay

From the second clean checkout and its authenticated retained prerequisites,
mount the original release-selected T13 issuance read-only. The controller
must verify the full original transcript, acceptance decision, diff and
receipt digest before replay. Supply a distinct replay identity.

```bash
python3 -IB "$A" replay "${INPUTS[@]}" "${POLICY[@]}" \
  --trial-id "$REPLAY_ID" --start-ns "$REPLAY_START_NS" \
  --original /retained/issued --original-sha256 "$ORIGINAL_RECEIPT_SHA256" \
  --out "$O/issued/$REPLAY_SNAPSHOT"
```

The adapter reconstructs W from B and the authenticated diff. It requires
the entire original projection and inspected scope to agree, records the
original receipt digest and seals separate controls. Run all T14 checks
in the independent checkout, with no further model call. Compare the
deterministic artifacts and decisions, and retain separate ELF identities.

## Offline controls

```sh
python3 -IB toolchain/trials/t13/test_offline.py -v
python3 -IB toolchain/trials/t13/test_offline.py -v \
  --lock out/input/50572984497-operator/evidence/distribution/sdk.lock.json \
  --assembly docs/operator/targets/gh-50572984497-1/sdk.json
```

The optional retained lock comparison checks real package paths and
digests. The remaining controls use inert, incomplete failure fixtures
with no valid handler, proof, executable, live approval or trial result.
They never invoke the SDK, compiler or test application.
