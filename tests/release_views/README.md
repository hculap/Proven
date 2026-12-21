# Independent release report checks

Run this offline in a trusted checkout, **after** the [operator](../../toolchain/adjudication/README.md)
has authenticated the upstream runs, collected the result and restored it from the exact four source
trees. The reader opens data files only. It never imports an application, a product implementation,
an operator module or a script from the evidence. Keep the inputs on a private read-only mount while
scanning. Parent and output must be separate direct directories. The tree check hashes every regular
file, including logs, and rejects links, devices and aliases. It streams large files without unpacking
them.

Supply the independently authenticated digest of each input. A digest calculated solely from an
applicant's copy cannot establish provenance. Keep the original four runs and each restored release
in separate directories named by the actual run IDs. No paths inside a restored run need changing.

## Offline commands

Use the locked Python environment described in [tests/report](../report/README.md). The reader pins
the original [Draft 2020-12 schema](../../schemas/report-v1.json). Use isolated Python and disable bytecode.

```bash
PY="$VALIDATOR/bin/python"
V=tests/release_views/check.py
"$PY" -IB tests/release_views/test_offline.py -v
"$PY" -IB tests/release_views/test_iteration.py -v

# One archived CLI or SDK run, with its previously authenticated whole-tree SHA-256.
"$PY" -IB "$V" run "$RUN_ROOT" --files-sha256 "$FILES_SHA"

# Repeat separately for each actual native and public award.
"$PY" -IB "$V" release "$RESTORED_ROOT" \
  --authentication "$RELEASE/authenticated.json" "$RELEASE_AUTH" \
  --docket-sha256 "$DOCKET_SHA"
```

For `run`, supply a working, PR or standalone directory. Its file-map digest uses compact sorted UTF-8
JSON of relative path to SHA-256 plus a final LF. For an original role use the corresponding
`inputs.<role>.filesSha256` in the authenticated docket. The intrinsic report input maps use compact
sorted JSON **without** that LF. A release must go through `release` or `refusal`.

The negative path checks the original views before checking the failure evidence. For an actual
public-only refusal retaining an authenticated native FULL decision, the receipt and docket select
the **native parent**. Keep the failure review's digest separate.

```bash
"$PY" -IB "$V" refusal "$REFUSAL_ROOT" --parent "$NATIVE_ROOT" \
  --authentication "$NATIVE/authenticated.json" "$NATIVE_AUTH" \
  --docket-sha256 "$NATIVE_DOCKET_SHA" --decision-sha256 "$FAILURE_REVIEW_SHA"
```

For a failure assessed directly from a PR use the original PR tree digest instead.

```bash
"$PY" -IB "$V" refusal "$REFUSAL_ROOT" --parent "$PR_ROOT" \
  --parent-files-sha256 "$PR_FILES_SHA" --decision-sha256 "$FAILURE_REVIEW_SHA"
```

## Interpretation

* Exit 0 means the supplied views agree with their records. Inspect `report.reportedStatus`,
  `report.original` and `report.expanded` even on exit 0. A coherent refusal gives FAIL and retains
  its diagnostics. `issuesDecision` is always false. A malformed or inconsistent capture exits
  nonzero. The reader creates no votes, receipts or replacement views.
* [pages.py](pages.py) compares each header, row, field, evidence label and relative target in order.
  A combined set of links cannot hide a reassignment between rows. The exact JSON command array
  remains authoritative where the human view joins it with commas. A null value prints
  `Unavailable`. In an accepted SI review a null gap means the reviewed findings had no open gaps.
* [views.py](views.py) checks the schema, direct sidecars, hashes, proof actions, identity of the
  published and tested executable, required sets, trust boundary and separate HTTP test status.
  [chain.py](chain.py) also checks the consumed strict decisions, role-specific checker observations,
  linked executable bytes, generated files, lineage and full output ledger on a restored release.
  The four original base views are stored in `release/runs/base/` while their evidence remains at
  the top level. The reader reassembles the original content map in memory and checks its digest
  before resolving those links. Open the unmodified original Markdown from its full standalone tree.
* [scope.py](scope.py) checks the exact dossier roster and support digests. It compares all findings
  displayed in the operator views with the reviewed originals, including every SI field. In a
  public-only failure the earlier positive native checks remain mandatory, while the review must
  supply a release diagnostic for each reason. Any omitted SI metadata is listed in `siMissing`.
  Only the operator's archived fields are compared. Unresolved results stay unresolved.
* Both release scopes check the exact external [resource measurements](../../docs/evidence/foundation/resources.json)
  under `release/support/foundation/`. The base revision in the authenticated docket selects the
  reviewed distribution below. Base, reproduction, extension and replay must agree on that revision.
  The adjudication workflow's own control commit is a separate identity.
* The original operator, acquisition authentication, eligibility reviews, individual catalogue
  findings, executed controls, branch protection, installation trust, and the authority behind the
  records remain separate obligations. These checks do not run the checker or verifier again.
  The ordinary [report validator](../report/validate.py) and all its expectations are unchanged.
  Its passing-diagnostic rule also applies to a retained original FULL. This supplementary reader
  instead verifies the original FULL against the actual parent and requires the additional failure
  diagnostics on the public refusal.
* Unit fixtures are ephemeral text. They exercise consistent and adversarial records without
  claiming any execution, measurement, issuance or successful release. Synthetic round trips use
  the table layout for boilerplate. Literal cell and link controls check the independent readings.

## Iteration hold

The [iteration amendment](../../docs/POC-ITERATION-SCOPE.md) blocks both
native and public acceptance without every reviewed latency window.
R7, R8 and R9 remain readable with `release.attachments.iteration.status`
set to `BLOCKED`. Their original recorded status retains its historical
meaning. An archived R9 diagnostic result cannot qualify a later exercise.

For a current release the independently selected reader checkout must
contain the approved transfer and matching reviewed evidence.
[iteration.py](iteration.py) reads these as data, checks the
[complete public packet](../../toolchain/adjudication/ITERATION.md),
recomputes the tool digests and compares every setup, cold and warm
window in the JSON and Markdown catalogues. G6 must link both catalogues.
Native G6 and public G9 respectively cite the matching signed descriptor
and every iteration attachment. The report and its Markdown table must
carry the same links. The external reader rejects unknown releases, mixed
archives, incomplete reviews, repeated execution identities, stale results,
late or ambiguous windows and missing direct findings. The active transfer
does not replace the assessment of private captures or the original checker.

## Distribution attachments

| Candidate | Docket controller | Directory under `release/support/` |
| --- | --- | --- |
| [R7](../../docs/evidence/sdk-r7/README.md) | `7401ad6ebaa7fc51324fbec66a004ba59309ebcb` | `sdk-r7/` |
| [R8](../../docs/evidence/sdk-r8/README.md) | `7dde37421827058d57ae24aa291c838d573a4dab` | `sdk-r8/` |
| [R9](../../docs/evidence/sdk-r9/README.md) | `eb28db19e760a4a5729c2cd87b154959b521aa1c` | `sdk-r9/` |

The [source and digest pins](scope.py) keep all three qualifications separate.
A release from an unknown revision, a mixed SDK directory or a renamed
record with different bytes fails validation. The `run` check and a refusal rooted directly in a PR
remain available for historical evidence. Native reviews may cite individual authenticated records.
Their `attachments.sdk` stays null.

A public dossier needs all five pinned files. Each review must identify the selected revision and
cite the following files directly in its own evidence map. Additional authenticated links are allowed.

| Finding | Required direct references under the selected SDK directory |
| --- | --- |
| SI04 distribution | `descriptor.json`, `qualification.json`, `differences.json`, `REVIEW.md` |
| SI05 timing | `timings.json`, `qualification.json`, `REVIEW.md` |

The reader checks the installation identities and indexes against the qualifying source, package
and measured tool digests. `attachments.sdk.status` describes only this distribution. Keep the
original signed workflow outcomes, failed attempts, installer evidence, raw timing logs and the
separate reviews. The [R8](../../docs/evidence/sdk-r8/REVIEW.md) and
[R9](../../docs/evidence/sdk-r9/REVIEW.md) signed workflows remain failed. Their qualification
results are separate. The reader cannot establish T13, T14, original FULL or a public release.

## R9 public developer evidence

Follow the [public dossier procedure](../../toolchain/adjudication/DOSSIER.md) in addition to
the original operator procedure. The [R9 reader](developer.py) requires G9, SI04 and SI05 to
identify the same candidate. G9 must cite every pinned file under `release/support/developer/`
directly. The [reviewed packet](../../docs/evidence/developer-r9/observations.json) supplies
the request, observations and the `authenticated.json` and `replay.json` pairs for `background`,
`checks`, `dev` and `strict`. Keep the [review](../../docs/evidence/developer-r9/review.json),
[separate decision](../../docs/evidence/developer-r9/eligibility.json), [owner requirement](../../docs/POC-DEVELOPER-SCOPE.md)
as `requirement.md` and [timing log](../../docs/evidence/developer-r9/warm_latency.log) as
`warm_latency.txt` byte for byte.

G6 must cite both catalogue views. The reader compares the separate decision and the G9, SI04
and SI05 findings against their JSON and Markdown catalogue sections, including each evidence
path and digest. It also checks the G6 record before the catalogue links were added. Review the
rest of the catalogue and its provenance separately. Both operator report views still require
the original roster and exact links. An R9 native result has no developer decision.

For an R9 public result, `release.attachments.developer` keeps the
[workflow windows](../../docs/evidence/developer-r9/checks/replay.json) in `warmWindowsNs` and
the original [SI05 sample](../../docs/evidence/sdk-r9/timings.json) in `si05IntervalsNs`.
The [provisional five-second budget](../../docs/POC-DEVELOPER-SCOPE.md) applies to each of
these warm intervals. Cold starts and full verification timings remain separate. The archived
workflow decision retains `releaseCredit: false`. A successful consistency check supplies no
signature, enrollment, trial, proof or release authority.
