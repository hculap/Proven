# SI03 review for Proven 0.1.6

The [R7 proposal](baselines/supplement-r7.json) has SHA-256
`87c0cc692a40b738d6a5607e73ee3042b75d913e753c0e7276e44aca244ba0da`.
Retain this digest and the revisions below outside the candidate. Only an
independent operator can authenticate the inputs. The proposal grants no
approval, execution authority or release credit.

| Input | Git commit |
| --- | --- |
| [Prior SI03 reference](RELEASE-015.md) | `9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a` |
| Signed R6 source | `64916fd78fb5caae1594e6f947affdd383a748bf` |
| R7 reference | `a0003a2fb9fa51505f46f2523757892b71bb002f` |

## Scope of the comparison

The prior reference and the signed R6 source have identical
[SI03 inputs](authority.py) and generated trees for Inventory, Hello
and Echo. The R7 transition changes exactly five files in that selection.

* Reverse one 0.1.6 to 0.1.5 change for the local `proven` package in
  each of `tools/proven/Cargo.toml` and `tools/proven/Cargo.lock`.
* Restore the exact previous lines of [Reader](../../runtime/src/json/reader.rt),
  the [generality description](../../framework/GENERALITY.md) and the
  [server generator](../../tools/proven/src/generation/server.rs).
  The [comparison](refresh.py) removes the schema helper and its tests
  and restores the former emission of the technical route.

Authenticate all five files on both sides and match the complete predecessor.
For these three projects, application files, dependency versions, formulas,
permissions, bindings, independent expectations, witnesses and all 14
generated files per project stay identical. The [release tests](test_release.py)
compare each complete tree with the pinned hashes and with its paired export.

**The set of requests that can reach a handler changes.** The
[owner decision](../../docs/reviews/r7-member-names.md) and
[verification review](../../docs/reviews/r6/MEMBER-NAMES.md) cover the
interpretation only. R6 capped decoded JSON object names at 256 bytes along
with string values. R7 checks that limit on scalar values, including enum
labels. A decoded member name must match a declared identifier exactly.
The encoded request body still has a 1,024-byte cap. Keep the existing
syntax, UTF-8, surrogate, duplicate, list, depth and `flat-v1` rules.

The proposal records the distinguishing case under `memberNames`.
Each summary repeats it under `framework.memberNames`.
For the [wider fixture](../../tests/membernames/project/api.toml),
POST `/keys/257` with the sole required name made of 257 lowercase `k`
characters and the value `true`. Compact JSON takes 266 bytes. Spelling
the first letter as `\u006b` takes 271 bytes. The R6 reader should reject
both with 422 `invalid_input` before dispatch. R7 must reach
[the wider handler](../../tests/membernames/project/bodies/wider.rt)
and return 200 with that same field and value. The operation has no state
access. These outcomes specify the difference. Verify both spellings and
the negative boundaries in separate [native observations](../membernames/README.md).
The business proofs start after decoding.

**The generator changes how large schemas are embedded.** See
`schemaEmbedding` in the proposal and `framework.schemaEmbedding` in each
summary. The paired exports have OpenAPI lengths of 7,240 bytes for
Inventory, 2,508 for Hello and 4,734 for Echo. The generator keeps a
single `include_str!` through 8,192 bytes. Above that size it appends
ordered string constants, each containing at most 4,096 UTF-8 bytes.
The [binding audit](../../tools/proven/src/action/binding/server.rs)
reconstructs the expected function from the separately hashed document.
Its tests reject dropped, reordered, repeated, changed and oversized
constants. The [generator tests](../../tools/proven/src/generation/server.rs)
exercise the threshold, escaping and a multibyte character across a cut.

Use the R7 member-name fixture as data for both generators in the extra
test below. Its [canonical schema](../../tests/membernames/compare.py)
is 10,206 bytes with SHA-256
`c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116`.
R6 emits one `include_str!`. R7 appends 4,096, 4,096 and 2,014 bytes.
Only that function in `app/src/main.rt` may differ. The comparison covers
both schema files, proofs, bindings, source maps and all other generated
bytes. These diagnostic exports grant no authority over a fourth project.
The [failed builds](../membernames/README.md) with one large constant
produced no HTTP observations. Compare the readers in separate native
builds with the same large-schema generator on both sides.

## Host changes outside the selected inputs

The SI03 reference binds the selected files at `a0003a2`. Review the
complete diff to any later release source separately. In particular,
`7f090af519eeb7ba6835760a05e86a2742fb61bc` also checks cleanup during
replay and preserves cleanup errors alongside rejection diagnostics.
An extra error disqualifies a control requiring a single timeout.

```sh
signed6=64916fd78fb5caae1594e6f947affdd383a748bf
reference7=a0003a2fb9fa51505f46f2523757892b71bb002f
git --no-replace-objects diff "$signed6" "$reference7" -- tools/proven
git --no-replace-objects diff "$reference7" 7f090af519eeb7ba6835760a05e86a2742fb61bc -- tools/proven
```

* [The binding audit](../../tools/proven/src/action/binding/proof.rs)
  formerly expected path keys in sorted order. For `/pairs/{z}/{a}`, the
  generated proof binding specifies `[z, a]` while R6 expected `[a, z]`
  and rejected that binding. R7 checks the path in segment order, requires
  each declared capture exactly once and keeps query keys sorted. The
  [independent path tests](../../tests/pathorder/observe.py) distinguish
  `/pairs/7/11` from `/pairs/11/7`. None of the three SI03 examples
  exercises a multi-capture path. Require separate proof, caller and
  published-program checks before relying on this change.
* [The host driver](../../tools/proven/src/host/build.rs) retains an
  available child log when the interface deadline also expires. An
  existing timeout diagnostic previously could lack the reference.
  R7 adds it only for a checked path with nonblank bytes and no existing
  reference. The deadline still fails with exit 6. Check this in the
  actual timeout suite. This comparison makes no claim about that timing.
  At the R7 reference, successful build stages also require disposal of
  private scratch trees. A disappearing child directory may have already
  been removed by a stopped action. Check the cleanup and symlink controls
  on the exact release source.

## Reproduce the proposed inputs

Complete the [R6 procedure](RELEASE-015.md#reproduce) first. Use the same
trusted repository, Python operator, locked offline Rust environment
and generation function `export_review_pair`. Keep all six earlier
export directories. In the trusted repository take fresh projections of
the two named sources and a separate unchanged candidate.

```sh
set -eu
SIGNED_R6="$OUT/signed-r6"
SIGNED_R6_EXPORT="$OUT/signed-r6-export"
R7="$OUT/r7"
R7_EXPORT="$OUT/r7-export"
LARGE6="$OUT/signed-r6-large"
LARGE7="$OUT/r7-large"
CANDIDATE="$OUT/unchanged-r7"
mkdir "$SIGNED_R6" "$SIGNED_R6_EXPORT" "$R7" "$R7_EXPORT" "$CANDIDATE"
mkdir "$LARGE6" "$LARGE7"
git --no-replace-objects archive "$signed6" > "$OUT/signed-r6.tar"
git --no-replace-objects archive "$reference7" > "$OUT/r7.tar"
tar xf "$OUT/signed-r6.tar" -C "$SIGNED_R6"
tar xf "$OUT/r7.tar" -C "$R7"
tar xf "$OUT/r7.tar" -C "$CANDIDATE"
```

In isolation run the reviewed generation exporter twice per project
at each source. These measurements do not run the applications.

```sh
export_review_pair "$SIGNED_R6" "$SIGNED_R6_EXPORT"
export_review_pair "$R7" "$R7_EXPORT"
export_large_schema() (
  set -eu
  cd "$1/tools/proven"
  export CARGO_TARGET_DIR="$(mktemp -d)"
  unset PROVEN_G7_PRIOR
  for pass in A B; do
    PROVEN_G7_PROJECT="$R7/tests/membernames/project" \
    PROVEN_G7_POLICY="$R7/tests/membernames/project" \
    PROVEN_G7_NATIVE=1 PROVEN_G7_OUTPUT="$2/membernames-$pass" \
      cargo test --offline --locked --lib -- --ignored --exact \
        generation::generality::tests::export > "$2/$pass.log" 2>&1
    grep -Fx 'test generation::generality::tests::export ... ok' "$2/$pass.log"
  done
  diff -qr "$2/membernames-A" "$2/membernames-B"
)
export_large_schema "$SIGNED_R6" "$LARGE6"
export_large_schema "$R7" "$LARGE7"
```

In the trusted repository compare against every preceding reference.
Use absolute paths and fresh output locations.

```sh
python3 -IBS "$REVIEW/test_release.py" --repo . \
  --r5 "$R5" --r5-exports "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5" --signed-r5-exports "$SIGNED_R5_EXPORT" \
  --r6 "$R6" --r6-exports "$R6_EXPORT" \
  --signed-r6 "$SIGNED_R6" --signed-r6-exports "$SIGNED_R6_EXPORT" \
  --r7 "$R7" --r7-exports "$R7_EXPORT" \
  --schema-exports "$LARGE6" "$LARGE7" -v
python3 -IBS "$REVIEW/refresh.py" --repo . \
  --previous "$PREVIOUS" --current "$CURRENT" \
  --r4 "$R4_EXPORT" --r5 "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5_EXPORT" --r6 "$R6_EXPORT" \
  --signed-r6 "$SIGNED_R6_EXPORT" --r7 "$R7_EXPORT" \
  --output "$OUT/recreated-r7.json"
cmp "$OUT/recreated-r7.json" "$REVIEW/baselines/supplement-r7.json"
sha256sum "$OUT/recreated-r7.json"
```

Use an externally authenticated `SUPPLEMENT_SHA256` matching the proposal
and a fresh `RUN_ID` for the three unchanged controls.

```sh
compare_release_016() {
  project=$1
  python3 -IBS "$REVIEW/compare.py" --baseline "$REVIEW/baselines/$project.json" \
    --sha256 "$2" --supplement "$REVIEW/baselines/supplement-r7.json" \
    --supplement-sha256 "$SUPPLEMENT_SHA256" --trusted-root "$R7" \
    --trusted-generated "$R7_EXPORT/$project-A" --controller "$CANDIDATE" \
    --candidate "$CANDIDATE/examples/$project" --generated "$R7_EXPORT/$project-B" \
    --revision "$reference7" --run-id "$RUN_ID-$project" --out "$OUT/r7-$project"
}
compare_release_016 inventory 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
compare_release_016 hello 246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af
compare_release_016 echo 07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c
```

Each `summary.json` must say `UNCHANGED` with exit 0 for the exact R7
candidate against the R7 reference. This establishes byte identity in the
selected scope. It cannot establish equivalence across versions.

| Output | Expected decision |
| --- | --- |
| `framework/original` | `REJECTED` against de28 for nine protected paths. The original seven already include `server.rs`. |
| `framework/version` | `REJECTED` against signed R6 for the five changes above. |
| `framework/reference` | `UNCHANGED` against the pinned R7 reference. |

Retain the complete predecessor records under `framework/r6/r5/r4`.
The [hosted preflight](../ci/probe.py) still requires the three independent
denial controls and its own sealed proof and test evidence. Follow the
[hosted qualification procedure](RELEASE-014.md#hosted-qualification) with
the R7 file and its separate digest.
