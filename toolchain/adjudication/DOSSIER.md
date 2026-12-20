# Packaging an external review

The [adjudication procedure](README.md) fixes the operator and the four
authenticated inputs. A release reviewer checks the original evidence,
including the obligations behind each summary row of the [requirements
matrix](../../docs/REQUIREMENTS-MATRIX.md). Do this separately for native
and public release. The [packaging tool](dossier.py) has no authority to
award a pass, create a review, run a candidate or advance the controller.

Use a separate trusted checkout containing the packaging tool and Git
objects for the original control commits. Keep the executable operator
checkout on its approved revision. The queue checks the audit commit, the
prior receipt and the workflow, build and checker identities. Authenticate
the review and the audit through independent channels before using their
digests. A checksum supplied by the applicant cannot do this.

## Reviewer's files

The authored directory contains only `records/<ID>.json` and the cited
`support/` files. Make each finding a compact, sorted UTF-8 JSON object
with exactly one final LF. Follow [Record](../../tools/proven/examples/adjudicate/approval.rs).
An actual finding supplies all of the following.

* `id` identifies the criterion. `status` is the reviewer's decision.
  Only `VERIFIED` with an empty `gaps` array is eligible for packaging.
  Record open findings in the implementation ledger.
* `reviewer` identifies the person or agent that reviewed that evidence.
  `reason` describes observations, boundaries and results.
* `revision` and `runId` identify the observed input. T13, T14 and
  T14-replay use the original extension, second clean base and extension
  replay respectively, with their actual commits and report run IDs.
* `command` and `locations` are nonempty arrays of strings. Include the
  actual commands, source paths and original evidence locations needed to
  reproduce the finding.
* `evidence` maps paths **relative to support** to the SHA-256 of each
  file. The four `acquisition/<role>.json` records come from the audit.
  Refer to them by their authenticated hashes. The tool supplies their
  original bytes separately. Other evidence must be present in the
  authored directory. Respect the [public transport limits](README.md).

Keep a separate review JSON file outside the authored directory. Give it
`format` equal to `proven.external.review.v1`, `scope` equal to `native`
or `public`, the responsible `reviewer`, the canonical `auditSha256` and
a `records` object mapping each required ID to its reviewed record digest.
Include the measured positive integer `bootstrapMs` and `recheckMs`.
In `differences` explain any observed executable mismatch under
`reproduction` or `replay`. Use an empty object for identical pairs.
The Rust operator recomputes both comparisons and rejects unexplained
or spurious differences.

## Indexing the individual findings

Use [catalogue.py](catalogue.py) to prepare the authored directory from
external judgments. The file given to `--findings` has four keys. Set
`format` to `proven.external.findings.v1`, `scope` to `native` or
`public`, and `auditSha256` to the authenticated audit digest. The
`records` object maps each ID to the complete finding described above.
Include a distinct `T14-replay` finding for the extension replay.
The [catalogue roster](catalogue.py) adds A01 through A06 to the operator
roster. Public review also needs `G7 interface`, `G7 profile`, `G7 binding`
and `G7 trial`. These entries let readers inspect the supporting
claims separately. Reference all four authenticated acquisition records and use
exactly the remaining files as the contents of `$SUPPORT`.

```bash
python3 -IBS toolchain/adjudication/catalogue.py \
  --audit "$D/audit/authenticated.json" "$AUDIT_AUTH" \
  --findings "$FINDINGS" "$FINDINGS_SHA" --support "$SUPPORT" \
  --out "$AUTHORED"
```

Inspect the two generated `support/catalogue.*` views and all proposed
records. The G6 record references both views. F15 and G7 also reference
the evidence for their respective supporting claims. Authenticate the
resulting record digests in the external review **after** this step. A
missing judgment, unreferenced file, wrong audit or different run identity
invalidates the proposal.

## Local check

```bash
python3 -IBS toolchain/adjudication/test_dossier.py -v
python3 -IBS toolchain/adjudication/dossier.py \
  --review "$EXTERNAL_REVIEW" "$REVIEW_SHA" \
  --audit "$D/audit/authenticated.json" "$AUDIT_AUTH" \
  --authored "$AUTHORED" --out "$NEW_DOSSIER"
```

Review every packaged byte against the externally approved evidence,
including disclosure checks. Authenticate `docket.json` and use the exact
directory in the [release phase](README.md#external-decision-and-release).
A packaging failure changes no decision. Preserve its logs and use a
fresh output path for the next reviewed input.
