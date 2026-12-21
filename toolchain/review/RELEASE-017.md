# SI03 review for Proven 0.1.7

The [R8 comparison proposal](baselines/supplement-r8.json) has SHA-256
`774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16`.
Obtain the exact revisions and digest from outside the application.
This comparison grants no execution authority or approval.

## Scope

All selected SI03 inputs and generated outputs match the R7
[reference](RELEASE-016.md) at the signed R7 source. The direct transition
from that source to the new reference changes just the Proven version
in the two Cargo files within the [definition closure](authority.py).
Compare both complete trees before and after restoring those lines. Apply
the prior supplements recursively. Keep the reader decision, large schema
test and supporting evidence on the R7 edge where they were introduced.

Changes outside this closure have separate checks. Review the [host
changes](../../docs/reviews/r8-host/REVIEW.md) and their [exact file
hashes](../../docs/reviews/r8-host/pins.json). The response reader
derives input arity from the declaration and checks the full arm.
The dispatcher independently checks argument positions. Refusal reports
measure the supplied bytes and identify discrepancies using an external
operator record. These maps cannot establish a prior successful run.
The [extension operator](../trials/t13/README.md) keeps both the original
PR bindings and the standalone test assignments. None of these changes
authorize another attempt or change the [R7 outcome](../../docs/evidence/eligibility-r7/README.md).

## Reproduce

Follow the [R7 procedure](RELEASE-016.md#reproduce-the-proposed-inputs)
including the earlier exports and both large-schema controls. Keep the
same verified Rust toolchain, offline environment, trusted review scripts,
independent Git directory and absolute path variables. Project both inputs
from Git into empty directories and make a separate candidate copy.

```sh
set -eu
signed7=7401ad6ebaa7fc51324fbec66a004ba59309ebcb
reference8=37178295e2f00fc31d5c58f8a463b0dc26ef6a9a
git --no-replace-objects diff --full-index "$signed7" "$reference8" -- tools/proven
git --no-replace-objects diff "$signed7" "$reference8" -- toolchain/trials
SIGNED_R7="$OUT/signed-r7"
SIGNED_R7_EXPORT="$OUT/signed-r7-export"
R8="$OUT/r8"
R8_EXPORT="$OUT/r8-export"
CANDIDATE="$OUT/unchanged-r8"
mkdir "$SIGNED_R7" "$SIGNED_R7_EXPORT" "$R8" "$R8_EXPORT" "$CANDIDATE"
git --no-replace-objects archive "$signed7" > "$OUT/signed-r7.tar"
git --no-replace-objects archive "$reference8" > "$OUT/r8.tar"
tar xf "$OUT/signed-r7.tar" -C "$SIGNED_R7"
tar xf "$OUT/r8.tar" -C "$R8"
tar xf "$OUT/r8.tar" -C "$CANDIDATE"
```

Run each exporter in isolation after reviewing its source.

```sh
export_review_pair "$SIGNED_R7" "$SIGNED_R7_EXPORT"
export_review_pair "$R8" "$R8_EXPORT"
```

Use the trusted repository to validate every historical control.

```sh
python3 -IBS "$REVIEW/test_release.py" --repo . \
  --r5 "$R5" --r5-exports "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5" --signed-r5-exports "$SIGNED_R5_EXPORT" \
  --r6 "$R6" --r6-exports "$R6_EXPORT" \
  --signed-r6 "$SIGNED_R6" --signed-r6-exports "$SIGNED_R6_EXPORT" \
  --r7 "$R7" --r7-exports "$R7_EXPORT" \
  --signed-r7 "$SIGNED_R7" --signed-r7-exports "$SIGNED_R7_EXPORT" \
  --r8 "$R8" --r8-exports "$R8_EXPORT" \
  --schema-exports "$LARGE6" "$LARGE7" -v
python3 -IBS "$REVIEW/refresh.py" --repo . \
  --previous "$PREVIOUS" --current "$CURRENT" \
  --r4 "$R4_EXPORT" --r5 "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5_EXPORT" --r6 "$R6_EXPORT" \
  --signed-r6 "$SIGNED_R6_EXPORT" --r7 "$R7_EXPORT" \
  --signed-r7 "$SIGNED_R7_EXPORT" --r8 "$R8_EXPORT" \
  --output "$OUT/recreated-r8.json"
cmp "$OUT/recreated-r8.json" "$REVIEW/baselines/supplement-r8.json"
sha256sum "$OUT/recreated-r8.json"
```

Use the externally retained `SUPPLEMENT_SHA256` for R8 and a fresh
`RUN_ID`. Reject a missing predecessor or overlapping export directories.

```sh
compare_release_017() {
  project=$1
  python3 -IBS "$REVIEW/compare.py" --baseline "$REVIEW/baselines/$project.json" \
    --sha256 "$2" --supplement "$REVIEW/baselines/supplement-r8.json" \
    --supplement-sha256 "$SUPPLEMENT_SHA256" --trusted-root "$R8" \
    --trusted-generated "$R8_EXPORT/$project-A" --controller "$CANDIDATE" \
    --candidate "$CANDIDATE/examples/$project" --generated "$R8_EXPORT/$project-B" \
    --revision "$reference8" --run-id "$RUN_ID-$project" --out "$OUT/r8-$project"
}
compare_release_017 inventory 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
compare_release_017 hello 246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af
compare_release_017 echo 07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c
```

Each case must report `UNCHANGED` and exit 0 for the supplied candidate
against this reference. Retain all comparisons and the complete predecessor
chain under `framework/r7/r6/r5/r4`.

| Comparison | Required outcome |
| --- | --- |
| `framework/original` | `REJECTED` for the nine cumulative protected differences against de28 |
| `framework/version` | `REJECTED` for the two version changes against the signed R7 source |
| `framework/reference` | `UNCHANGED` against the exact R8 reference |

The [hosted qualification](RELEASE-014.md#hosted-qualification) must use
the R8 supplement and its external digest. It supplies the three semantic
controls, current proof, tests and decision evidence separately.
