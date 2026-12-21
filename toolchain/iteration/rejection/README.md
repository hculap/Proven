# Admission SI02 engineering controls

Run the operator harness only from a reviewed, read-only checkout in the disposable
hosted guest. [The intent](../../../docs/reviews/iteration-intent.md) and
[the independent source map](../../../docs/evidence/iteration-domain/evidence.json)
fix the three views, compiler, sources, policy, generated proof closure and witnesses.
The map comes from hosted run 50856660266. Its archived argument vectors for all
program actions give the command hashes in `records.py`. The archive is never an
input to the new proof run.

The [observer](../../../tests/iteration-rejection/observe.py) first checks the
unchanged regeneration and binding, the AnTT `Coverage` witness used by `initial`,
the full production proof including the validation theorem, verdict-to-ELF edge
and native suite receipts. Every control then changes one line of `app/src/main.rt`
in its own copy. No metadata, registered proof site, policy, application checkout
or SDK is edited. The operator requires the exact binding refusal before submitting
the isolated input to `engine::tests::authorized_program_failure`. That test asks
the ordinary pinned compiler to verify a complete program. No changed program is
run, given a grant or accepted for publication.

| Control at limit L | Witness at Seed | Required proof failure |
| --- | --- | --- |
| Add units ≤ 0 to the handler precondition | Units 1 is valid. Every valid unit is at least 1. | The dispatcher cannot establish `args`. |
| Add units ≠ L to the handler precondition | Units L must be admitted. Every other valid input still passes this premise. | The dispatcher cannot establish `args` at the same call. |
| Always return false | Units L requires true. | `admit` fails `limit`. |
| Always return true | Units L + 1 requires false. | `admit` fails `limit`. |
| Commit on `NoCall` | Units 0 is invalid and requires no commit. | The early return fails `step`. |
| Commit on `Ran_admit` | Units L is valid and requires no commit. | The ordinary return fails `step`. |

The two commit controls check a separate effect even though the only possible
state remains `Seed`. The range and counterexamples follow from the frozen rule.
An open goal alone cannot establish that an input is impossible. The formal
positive examples cover the invariant and both business decisions. Malformed
bytes, invalid HTTP responses and the independent installed SDK checks remain
separate. The registered broken view belongs to the repair exercise.

## Hosted run

Use the `iteration-domain.yml` preparation, matrix and sealing steps unchanged,
including the copy into `admission/upstream-cache` before warm-up. Substitute
only the guest command in the final proof step, from `out/build`.

```bash
"$GITHUB_WORKSPACE/toolchain/guest.sh" /bin/bash --noprofile --norc \
  "$GITHUB_WORKSPACE/toolchain/iteration/rejection/work.sh" "$DOMAIN_VARIANT"
```

Require the externally approved source revision, authenticated run, successful
first attempt and sealed archive for each of `baseline`, `edited` and `repair`.
Preserve the complete `evidence` tree and `checksums.txt` even on failure. The
driver retains fresh positives under `domain` and the six independent diffs,
policy results, requests, inputs, logs and rejection receipts under `rejection`.
A missing or different goal, changed transcript, timeout, syntax error, cache hit
on an application action, verdict or publication for a control fails the review.
The exact goal spellings are predictions from the pinned compiler. Confirm them
against the raw outputs before reporting any native observation.

## Read-only replay

Authenticate the artifact and source out of band. From the same reviewed
controller revision pass the external identifiers and the SHA-256 of the acquired
`checksums.txt`. The observer never extracts or executes captured content.

```bash
python3 -IBS tests/iteration-rejection/observe.py \
  --view "$DOMAIN_VARIANT" --evidence "$EXPANDED/evidence" \
  --revision "$REVISION" --run "$RUN_ID" --checksums-sha256 "$LEDGER_SHA256"
```

ARM-safe unit checks use synthetic diagnostic fragments. The optional archive
argument additionally checks the three frozen positive captures and every isolated
source diff. It expects `iteration-domain-<view>/evidence` under the supplied root.

```bash
python3 -IBS tests/iteration-rejection/test_observe.py --archives "$STUDY_ROOT" -v
```

For a single original positive, replace `--revision` and `--run` with
`--historical-positive` in the reader invocation. This mode requires the exact
original manifest digest. All modes are engineering evidence only and carry no
LAT, release, signed SDK or domain approval.
