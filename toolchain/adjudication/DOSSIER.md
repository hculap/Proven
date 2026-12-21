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

## Native and public release

The [owner's iteration amendment](../../docs/POC-ITERATION-SCOPE.md)
requires [the complete reviewed latency packet](ITERATION.md) for both
scopes. Public release also needs the separate
[developer workflow](../../docs/POC-DEVELOPER-SCOPE.md).
Set `MODE` to `native` or `public`. Use a clean, separately reviewed checkout at
`$REVIEW_SOURCE` with the active [transfer decision](../trials/TRANSFER.md).
Fetch the history for both study and adjudication controllers there. Keep
the [approved executable operator](README.md) in `$OPERATOR_REPO` at
`b7d0697fab4effd6552ca9917ee98c455f1c3e6f`. The latter cannot certify the
new requirement on its own. The separate operator below must clear the
ticket before the maintainer submits it.

```bash
set -euo pipefail
umask 077
git fetch --no-tags --no-write-fetch-head origin \
  refs/heads/ci/proven-studies refs/heads/ci/proven-adjudication
outer=(python3 -IBS toolchain/adjudication/publication.py --review-source "$REVIEW_SOURCE")
"${outer[@]}" export --scope "$MODE" --out "$SUPPORT" >"$D/$MODE-support-index.json"
```

Use a fresh support directory. Export independently rechecks the approved
baseline, review and measurement bindings. Any active hold stops export.
Cite every exported `iteration/` file and the matching signed SDK
descriptor directly from G6 for native or G9 for public. Keep each
setup, cold baseline, valid edit, rejection and repair in the catalogue.
Name `LAT01`, `LAT02`, `LAT03` and `LAT04` individually in that finding's
`reason` so both original report views display the assessed conditions.
Review the two LAT04 suites individually. Preserve every earlier hold
and failed measurement in the operator records.

For public release, reference every exported `developer/` file directly from G9,
including the separate decision, four pairs of authenticated and replayed
records, review, request, observations, timing log and requirement. The
exported log has a `.txt` suffix and retains its exact bytes. Cite the
matching SDK's descriptor, qualification, differences and review directly
in SI04. In SI05 cite timings, qualification and review. Use the same
product revision in all three findings. Add the remaining reviewed files
and keep all of the original findings, including the SI05 observations.
The catalogue displays a separate developer decision and preserves the
operator's original roster.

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
python3 -IBS toolchain/iteration/eligibility_tests.py -v
python3 -IBS toolchain/adjudication/test_iteration.py -v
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

## Before submitting either ticket

After the original operator prepares the selected ticket, pause before
pushing. In the separate review checkout, use the externally inspected
control, ticket, docket and predecessor pins. Import the prepared commit
without changing the worktree.

```bash
git fetch --no-tags --no-write-fetch-head "$OPERATOR_REPO" "$CONTROL"
"${outer[@]}" inspect --scope "$MODE" --ticket "$D/$MODE.json" "$RELEASE_TICKET_SHA" \
  --control "$CONTROL" --previous "$TIP" --docket-sha256 "$DOCKET_PIN" \
  >"$D/inspected-$MODE.json"
test "$(git ls-remote origin refs/heads/ci/proven-adjudication | cut -f1)" = "$TIP"
```

Compare the returned pins with the reviewed ticket. The outer check
authenticates the original operator build and the exact commit, matches
the two trial roles against the enrolled original and replay, and checks
the public support bytes, direct links and both catalogue views. A local
inspection never signs or submits a ticket. Retain the output with the
operator records. Only submit the inspected commit if the separate
review and the live predecessor still agree.
