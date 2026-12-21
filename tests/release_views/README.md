# Independent R7 report checks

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
* This R7 handoff also checks the exact external [resource measurements](../../docs/evidence/foundation/resources.json)
  under `release/support/foundation/`. Public release checks additionally require the reviewed
  [R7 distribution records](../../docs/evidence/sdk-r7/README.md) under `release/support/sdk-r7/`,
  including the corrected qualification. `attachments.sdk.status` identifies that separate
  distribution result. It cannot grant an application or release decision. Preserve the role-specific
  signed installer, timing, failed attempts, raw reviews and comparison evidence independently.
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
