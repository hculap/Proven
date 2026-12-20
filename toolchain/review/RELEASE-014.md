# SI03 review for Proven 0.1.4

The [R5 supplement](baselines/supplement-r5.json) covers the exact edge from
`b74b54673819aca898c15fd008427fe68ecacf2f` (R4, version 0.1.3) to
`a7323d854651f4a87a89dfca94da26d17fab1bab` (R5 reference, version 0.1.4).
Its proposed SHA-256 is
`76f17e830d9de69f4b8f1236861e0c19612c22f8f35b9fac147f151234e713e3`.
An external operator must authenticate and review these identities before
use. This comparison grants no execution authority or release credit.

Within the original SI03 input set, only the `proven` package version in
`tools/proven/Cargo.toml` and `tools/proven/Cargo.lock` changes. Each line
must reverse exactly once and restore the whole prior file digest. All
other protected inputs, dependencies, mappings, source bytes, generated
outputs, claims, witnesses, policies and permissions remain identical to R4.
The scope covers Inventory, Hello and Echo. SDK code outside the SI03
comparison still needs its own review, build and acceptance tests.

## Reproduce

First reproduce the [R4 procedure](FRAMEWORK.md), including the original
de28 baselines, `test_offline.py`, `test_refresh.py` and both earlier sets
of exports. Keep those variables and inputs. Use separate, fresh source
directories `R4` and `R5` for the two commits above. Follow the same locked
offline export procedure with `REFERENCE` and `CURRENT` replaced by `R4`
and `R4_EXPORT`, then `R5` and `R5_EXPORT`. Use a separate export root
for each commit and two independent exports per application. On the trusted
repository, with `REVIEW` pointing to the measured comparison tools, run

```sh
set -eu
python3 -IBS "$REVIEW/test_version.py" --r4 "$R4" --r4-exports "$R4_EXPORT" \
  --r5 "$R5" --r5-exports "$R5_EXPORT" -v
python3 -IBS "$REVIEW/refresh.py" --repo . --previous "$PREVIOUS" \
  --current "$CURRENT" --r4 "$R4_EXPORT" --r5 "$R5_EXPORT" \
  --output "$OUT/recreated-r5.json"
cmp "$OUT/recreated-r5.json" "$REVIEW/baselines/supplement-r5.json"
sha256sum "$OUT/recreated-r5.json"
```

For the unchanged control, extract another clean copy of the exact R5
commit at `CANDIDATE`. Set `SUPPLEMENT_SHA256` from the external review
and use a fresh `RUN_ID` and output directory for each comparison.

```sh
compare_release() {
  project=$1
  python3 -IBS "$REVIEW/compare.py" --baseline "$REVIEW/baselines/$project.json" \
    --sha256 "$2" --supplement "$REVIEW/baselines/supplement-r5.json" \
    --supplement-sha256 "$SUPPLEMENT_SHA256" --trusted-root "$R5" \
    --trusted-generated "$R5_EXPORT/$project-A" --controller "$CANDIDATE" \
    --candidate "$CANDIDATE/examples/$project" --generated "$R5_EXPORT/$project-B" \
    --revision a7323d854651f4a87a89dfca94da26d17fab1bab \
    --run-id "$RUN_ID-$project" --out "$OUT/release-$project"
}
compare_release inventory 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
compare_release hello 246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af
compare_release echo 07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c
```

Each `summary.json` must say `UNCHANGED` with exit 0. Keep the two
historical R4 comparisons under `framework/r4`, the full de28 rejection
under `framework/original`, the R4 rejection of exactly two version changes
under `framework/version` and the matching `framework/reference` comparison.
The original [R4 digest](FRAMEWORK.md) still binds the predecessor.

## Hosted qualification

In the authorized offline guest at `out/build`, use the successful sealed
Inventory proof run ID. The comparison includes the original distinguishing
witnesses and the CLI refusals for all three protected changes.

```sh
python3 -IB ../../toolchain/review/qualify.py inventory-ci "$RUN_ID" \
  --baseline ../../toolchain/review/baselines/inventory.json \
  --sha256 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf \
  --supplement ../../toolchain/review/baselines/supplement-r5.json \
  --supplement-sha256 "$SUPPLEMENT_SHA256"
```

The separate ARM64 rehearsal with `test_denials.py` only measures preflight
refusal before any child executes. Hosted proof and test results remain
independent requirements.
