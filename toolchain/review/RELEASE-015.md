# SI03 review for Proven 0.1.5

The [R6 proposal](baselines/supplement-r6.json) has SHA-256
`8e26612a110afdec839befb7dd41ef4a28bec1240c6d51ea991e10f68d7b72f4`.
Authenticate that digest and the source revisions outside the submission.
The proposal grants no approval, execution authority or release credit.

| Input | Git commit |
| --- | --- |
| [Original](README.md) | `de28c482d2ff1cc4a87f7ca0156a68032f4d671f` |
| [R4 framework reference](FRAMEWORK.md) | `8bba6c2e9f7f410794b0fa3e02fdcf4ab24996cf` |
| R4 release | `b74b54673819aca898c15fd008427fe68ecacf2f` |
| [R5 reference](RELEASE-014.md) | `a7323d854651f4a87a89dfca94da26d17fab1bab` |
| Signed R5 source, `sdk-v0.1.4-r5` | `e3e2d4ef1c64905306d41a75a3599aa48f7998e1` |
| R6 reference | `9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a` |

## What changed

The R5 reference and signed R5 source have identical SI03 inputs and
exports for Inventory, Hello and Echo. In that closure the only change
from signed R5 to R6 is the local `proven` version in
`tools/proven/Cargo.toml` and `tools/proven/Cargo.lock`. The comparison
requires exactly one reversal from 0.1.5 to 0.1.4 in each, then authenticates
both entire predecessor files. The dependency list, permissions, app
sources, contracts, references, generated code, bindings, witnesses, proof
inputs and operation cards must remain identical. Neither an equal pair of
forged exports nor a local review can change the accepted digests.

The host also changes outside the selected [SI03 inputs](authority.py).
Review the two commits with the following command.

```sh
signed=e3e2d4ef1c64905306d41a75a3599aa48f7998e1
reference=9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a
git --no-replace-objects diff "$signed" "$reference" -- tools/proven
```

In [host/mutations.rs](../../tools/proven/src/host/mutations.rs), a checker
refusal before the deadline build starts can have no build rejection file.
Previously a read of that absent file could mask the original diagnostic.
R6 preserves the refusal. Only a sole build `TIMEOUT` with exit 6 and
`timeout=true` in the matching rejection file qualifies for inspection
as an interrupted build. The control still forbids a publication, records
`ERROR` and earns no semantic kill. This changes failure reporting and
narrows recognition of the deadline control. It confers no new project
permissions or business guarantee. Verify the actual refusal, publication
and mutation controls independently of this comparison.

## Reproduce

Follow the [original](README.md#reproduce-the-pins), [R4](FRAMEWORK.md#reproduce-the-comparison)
and [R5](RELEASE-014.md#reproduce) procedures in order. Retain the six
production exports for each revision under `PREVIOUS`, `CURRENT`,
`R4_EXPORT` and `R5_EXPORT`. Use the same reviewed, locked, offline Rust
toolchain to generate two further sets under `SIGNED_R5_EXPORT` and
`R6_EXPORT`. Use fresh, disjoint directories for each revision and pair.
Run only the reviewed generation exporter and operator tests. Do not execute
an application submission.

In the trusted repository extract two more authenticated Git sources and
a separate copy of the unchanged control. Use absolute paths throughout.

```sh
set -eu
SIGNED_R5="$OUT/signed-r5"
SIGNED_R5_EXPORT="$OUT/signed-r5-export"
R6="$OUT/r6"
R6_EXPORT="$OUT/r6-export"
CANDIDATE="$OUT/unchanged-r6"
mkdir "$SIGNED_R5" "$SIGNED_R5_EXPORT" "$R6" "$R6_EXPORT" "$CANDIDATE"
git --no-replace-objects archive "$signed" > "$OUT/signed-r5.tar"
git --no-replace-objects archive "$reference" > "$OUT/r6.tar"
tar xf "$OUT/signed-r5.tar" -C "$SIGNED_R5"
tar xf "$OUT/r6.tar" -C "$R6"
tar xf "$OUT/r6.tar" -C "$CANDIDATE"
```

In the isolated offline builder use fresh target directories for both
trusted exports. The two deadline tests run on the binary target.

```sh
export_review_pair() (
  set -eu
  cd "$1/tools/proven"
  export CARGO_TARGET_DIR="$(mktemp -d)"
  unset PROVEN_G7_PRIOR
  for app in inventory hello echo; do
    for pass in A B; do
      PROVEN_G7_PROJECT="$1/examples/$app" PROVEN_G7_POLICY="$1/examples/$app" \
      PROVEN_G7_NATIVE=1 PROVEN_G7_OUTPUT="$2/$app-$pass" \
        cargo test --offline --locked --lib -- --ignored --exact \
          generation::generality::tests::export > "$2/$app-$pass.log" 2>&1
      grep -Fx 'test generation::generality::tests::export ... ok' "$2/$app-$pass.log"
    done
    diff -qr "$2/$app-A" "$2/$app-B"
  done
)
export_review_pair "$SIGNED_R5" "$SIGNED_R5_EXPORT"
export_review_pair "$R6" "$R6_EXPORT"
(
  cd "$R6/tools/proven"
  export CARGO_TARGET_DIR="$(mktemp -d)"
  cargo test --offline --locked --bin proven -- host::mutations::tests::deadline \
    > "$OUT/deadlines.log" 2>&1
  grep '^test result: ok. 2 passed; 0 failed;' "$OUT/deadlines.log"
)
```

Back in the trusted Git repository verify the two additional inputs and
all four predecessor measurements. Keep the original three baseline pins
and the R4 and R5 supplements unchanged.

```sh
python3 -IBS "$REVIEW/test_release.py" --repo . \
  --r5 "$R5" --r5-exports "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5" --signed-r5-exports "$SIGNED_R5_EXPORT" \
  --r6 "$R6" --r6-exports "$R6_EXPORT" -v
python3 -IBS "$REVIEW/refresh.py" --repo . --previous "$PREVIOUS" \
  --current "$CURRENT" --r4 "$R4_EXPORT" --r5 "$R5_EXPORT" \
  --signed-r5 "$SIGNED_R5_EXPORT" --r6 "$R6_EXPORT" \
  --output "$OUT/recreated-r6.json"
cmp "$OUT/recreated-r6.json" "$REVIEW/baselines/supplement-r6.json"
sha256sum "$OUT/recreated-r6.json"
```

Use the [R5 comparison and hosted qualification commands](RELEASE-014.md)
with the externally reviewed R6 digest in `SUPPLEMENT_SHA256`, the file
`supplement-r6.json`, the R6 source and export roots, the R6 reference
revision above and fresh output and run IDs. Each unchanged control must
return exit 0 with `UNCHANGED`. Inspect the evidence under `framework/`.

| Folder | Expected result |
| --- | --- |
| `original`, `r5/original`, `r5/r4/original` | Original de28 authority rejects the protected differences for each revision. |
| `version`, `r5/version` | The immediate signed predecessor rejects exactly the two version changes. |
| `reference`, `r5/reference`, `r5/r4/reference` | The respective pinned reference matches every selected input. |

Verify every linked hash. Hosted qualification also requires the sealed
Inventory proof run, three independently distinguishing control witnesses
and the corresponding CLI policy refusals. Local comparisons and the two
host regression tests cannot establish those outcomes.
