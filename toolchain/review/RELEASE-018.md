# SI03 review for Proven 0.1.8

The [R9 comparison proposal](baselines/supplement-r9.json) has SHA-256
`b5eedd7027fb2caaca1768c1c74e915bd47cfe70f53e76ad1c2a61c37312cd98`.
Retain that digest and both revisions outside the application. This
procedure compares definitions. It does not issue approvals or verdicts.

## Scope of the change

Compare the signed R8 source against the R8 reference before applying the
R9 change. Within the [definition closure](authority.py), only Cargo.toml
and Cargo.lock change. The new host uses signal-hook for cancellation and
supervision. Its manifest pins 0.3.18 with default features disabled.
The lock adds signal-hook, signal-hook-registry, errno, windows-sys and
windows-link. Both local package version fields become 0.1.8. The
[controls](test_developer_release.py) check every original crate, the new
edges, exact file bytes and both export trees, and independently compare
the three sets of generated files and application rules.

The old version-only inverse cannot restore the additional lines. The
[fixed R9 inverse](refresh.py) first authenticates both whole files,
applies a fixed line edit, then requires exact R8 digests. Every prior
comparison still runs, including R7's member-name decision and schema
control. An applicant cannot select the inverse or submit alternate
package versions. The [developer workflow](../../docs/DEVELOPER-ACCEPTANCE.md)
and [installed distribution](../sdk/) require their own reviews.

## Reproduce

Run the [R8 procedure](RELEASE-017.md#reproduce) including all ancestor
exports, tests and large-schema controls. Keep the same trusted toolchain,
read-only projections and absolute variables. Create new directories outside
the project. The following commands run from an independent Git checkout.

```sh
set -eu
signed8=7dde37421827058d57ae24aa291c838d573a4dab
reference9=3569861804e7c3dd5fc952a5991e88e100946491
git --no-replace-objects diff --full-index "$signed8" "$reference9" -- tools/proven
git --no-replace-objects diff "$signed8" "$reference9" -- toolchain/trials
SIGNED_R8="$OUT/signed8-source"
SIGNED_R8_EXPORT="$OUT/signed8-export"
R9="$OUT/r9-source"
R9_EXPORT="$OUT/r9-export"
CANDIDATE="$OUT/r9-copy"
mkdir "$SIGNED_R8" "$SIGNED_R8_EXPORT" "$R9" "$R9_EXPORT" "$CANDIDATE"
git --no-replace-objects archive "$signed8" > "$OUT/signed8.tar"
git --no-replace-objects archive "$reference9" > "$OUT/r9.tar"
tar xf "$OUT/signed8.tar" -C "$SIGNED_R8"
tar xf "$OUT/r9.tar" -C "$R9"
tar xf "$OUT/r9.tar" -C "$CANDIDATE"
```

Review every pinned dependency and verify each cached crate against its
lock digest. Run each exporter in isolation with only the corresponding
source and locked dependencies available. Use a fresh build directory per
revision.

```sh
export_review_pair "$SIGNED_R8" "$SIGNED_R8_EXPORT"
export_review_pair "$R9" "$R9_EXPORT"
```

Use these commands in the trusted checkout. All twelve pairs of input
directories in the history must be distinct. Missing, partial, substituted
and overlapping inputs must fail.

```sh
python3 -IBS "$REVIEW/test_developer_release.py" --repo . \
  --r8 "$R8" --r8-exports "$R8_EXPORT" \
  --signed-r8 "$SIGNED_R8" --signed-r8-exports "$SIGNED_R8_EXPORT" \
  --r9 "$R9" --r9-exports "$R9_EXPORT" -v
python3 -IBS "$REVIEW/refresh.py" --repo . \
  --previous "$PREVIOUS" --current "$CURRENT" \
  --r4 "$R4_EXPORT" --r5 "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5_EXPORT" --r6 "$R6_EXPORT" \
  --signed-r6 "$SIGNED_R6_EXPORT" --r7 "$R7_EXPORT" \
  --signed-r7 "$SIGNED_R7_EXPORT" --r8 "$R8_EXPORT" \
  --signed-r8 "$SIGNED_R8_EXPORT" --r9 "$R9_EXPORT" \
  --output "$OUT/recreated-r9.json"
cmp "$OUT/recreated-r9.json" "$REVIEW/baselines/supplement-r9.json"
sha256sum "$OUT/recreated-r9.json"
```

Set `SUPPLEMENT_SHA256` from the external R9 pin. Use a fresh `RUN_ID`
and the two independent exports for each application.

```sh
compare_release_018() {
  project=$1
  python3 -IBS "$REVIEW/compare.py" --baseline "$REVIEW/baselines/$project.json" \
    --sha256 "$2" --supplement "$REVIEW/baselines/supplement-r9.json" \
    --supplement-sha256 "$SUPPLEMENT_SHA256" --trusted-root "$R9" \
    --trusted-generated "$R9_EXPORT/$project-A" --controller "$CANDIDATE" \
    --candidate "$CANDIDATE/examples/$project" --generated "$R9_EXPORT/$project-B" \
    --revision "$reference9" --run-id "$RUN_ID-$project" --out "$OUT/r9-$project"
}
compare_release_018 inventory 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
compare_release_018 hello 246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af
compare_release_018 echo 07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c
```

Each case must return 0 and report `UNCHANGED` for this supplied
candidate. Keep all three comparison trees including
`framework/r8/r7/r6/r5/r4` and retain the output hashes.

| Comparison | Required outcome |
|---|---|
| `framework/original` | `REJECTED` for the nine cumulative protected differences against de28 |
| `framework/version` | `REJECTED` for the two changed package files against signed R8 |
| `framework/reference` | `UNCHANGED` against the exact R9 reference |

The [hosted qualification](RELEASE-014.md#hosted-qualification) must bind
the same supplement, its external digest and the actual candidate.
Preserve separate checks of the semantic changes, proof, tests and
decisions.
