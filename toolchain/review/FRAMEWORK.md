# R4 operation comparison

Use the [original procedure](README.md) to reproduce the three protected
de28 baselines. Their contents and external digests still apply. The
framework now qualifies the names of two HTTP types and records two more
assembly spans. A direct, unapproved comparison with the old controller
must still return `REJECTED`. The current reference needs its own trusted
operator pin and a review of those protected differences.

## Recorded scope

The historical reference is `de28c482d2ff1cc4a87f7ca0156a68032f4d671f`.
The framework reference is `8bba6c2e9f7f410794b0fa3e02fdcf4ab24996cf`.
The proposed [supplement](baselines/supplement-r4.json) has SHA-256
`27e659ef7ee211c9a0ab9f57485013cf2095e3a9d3f420d6f661913c0060af4b`.
Confirm all three identities outside the submission before use. A matching
local file alone cannot authorize a framework update.

[The independent comparator](refresh.py) limits the change to these files
and checks every other byte in the original comparison sets.

| Protected input | Difference to review | Limit |
| --- | --- | --- |
| `tools/proven/Cargo.toml`, `tools/proven/Cargo.lock` | Local package version changes from 0.1.0 to 0.1.3 | Dependency identities stay fixed. |
| `src/generation/generality/capture.rs` under `tools/proven` | The generated signed-path check requires a negative value after a minus sign. | A defensive typed check for value zero with the bytes `-0` previously returned true and now returns false. The wire decoder already rejects that spelling. None of these three applications has a signed path parameter. Their generated AnTT sources and typed implementation identities stay fixed. |
| `src/generation/server.rs`, `src/generation/typed.rs` under `tools/proven` | The generator qualifies the runtime types. It records source spans for the submitted test caller and ordinary proof. | Every existing mapping, argument, clause, generated call, policy and permission remains present. |
| Generated `app/src/main.rt` | Remove the `Response` and `Frame` imports. Fully qualify their three uses in the signatures of `prepare` and `render`. | Reverse the exact literal changes once each and check the full historical digest. |
| Generated `sources.json` | Append `tests/caller.rt` to `app/src/witnesses.rt` and `proofs/Lib.antt` to `app/proofs/Lib.antt`. | The first span ends the test module. The second begins the proof module. Check the original bytes, all previous spans and both new rows. |

Every row above is reproduced from the pinned source pair and both
generation measurements below. For the signed-path example see the
[neutral lexical control](../../tests/evidence/signed_path.py) and the
[published profile](../../docs/sdk/USER-GUIDE.md). No rule about signed
parameters is inferred from exercising Inventory, Hello or Echo.

The supplement stores the exact hashes and the historical lines needed to
reconstruct the selected old controller files. Each `restore` tuple has a
zero-based half-open range in the new text and the removed old text. The
comparator applies the tuples in reverse order. It reads them as data and
checks the recovered bytes against the original external pins. It chooses
the assembly format from the measured generator digest. Deleting a row
cannot request the old format.

The comparison requires identical application files, references, contract
formulas, imports, lexical dependencies, premises, guarantees, access,
effects, operation bindings, invariants, examples and permissions. It checks
the entire original selected controller, including unchanged generated
AnTT, proofs, test modules, route tables and OpenAPI. The external Echo
policy still grants no writable paths. The review concerns the three
named applications only. It gives no general equivalence proof, change
to the owner's decision, new review authority or trial access.

## Reproduce the comparison

Use the original `base.tar`, unpacked historical source `HISTORICAL`, and
two verified exports per app from the [original procedure](README.md).
Keep those six exports under `PREVIOUS` as `inventory-A`, `inventory-B`,
`hello-A`, `hello-B`, `echo-A` and `echo-B`. The operator supplies a measured
`REVIEW` directory from outside the application. In a separate trusted
Git repository with both immutable commits, prepare fresh locations.

```sh
set -eu
revision=8bba6c2e9f7f410794b0fa3e02fdcf4ab24996cf
OUT=$(mktemp -d)
REFERENCE="$OUT/reference"
CURRENT="$OUT/export"
mkdir "$REFERENCE" "$CURRENT"
git --no-replace-objects archive --format=tar "$revision" > "$OUT/current.tar"
tar xf "$OUT/current.tar" -C "$REFERENCE"
```

On the reviewed offline builder with the same locked Rust toolchain as the
original procedure, use the paths above. Do not execute a submission.

```sh
set -eu
(
  cd "$REFERENCE/tools/proven"
  export CARGO_TARGET_DIR="$(mktemp -d)"
  for app in inventory hello echo; do
    for sample in A B; do
      PROVEN_G7_PROJECT="$REFERENCE/examples/$app" \
      PROVEN_G7_POLICY="$REFERENCE/examples/$app" \
      PROVEN_G7_NATIVE=1 PROVEN_G7_OUTPUT="$CURRENT/$app-$sample" \
      cargo test --locked --offline --lib -- --ignored --exact \
        generation::generality::tests::export > "$CURRENT/$app-$sample.log" 2>&1
    done
    diff -qr "$CURRENT/$app-A" "$CURRENT/$app-B"
  done
)
python3 -IB "$REVIEW/test_offline.py" --trusted-root "$HISTORICAL" \
  --measurements "$PREVIOUS" --capture "$OUT/historical-controls" -v
python3 -IB "$REVIEW/test_refresh.py" --historical "$HISTORICAL" \
  --reference "$REFERENCE" --previous "$PREVIOUS" --current "$CURRENT" -v
```

Back in the trusted Git repository verify the exported controller and
outputs against Git and the external digests. Preserve this independent
review separately from any source update or execution approval.

```sh
set -eu
python3 -IB "$REVIEW/refresh.py" --repo . --previous "$PREVIOUS" \
  --current "$CURRENT" --output "$OUT/recreated.json"
cmp "$OUT/recreated.json" "$REVIEW/baselines/supplement-r4.json"
sha256sum "$OUT/recreated.json"
```

For the inert comparison, take a second independently authenticated source
copy at `CANDIDATE`, its measured commit `REVISION`, and its separately
measured export for each app at `GENERATED/<app>-B`. For the unchanged
control this is the second export above. Keep the two source roots
physically separate. Obtain `SUPPLEMENT_SHA256` independently.

```sh
set -eu
compare_project() {
  project=$1
  python3 -IB "$REVIEW/compare.py" --baseline "$REVIEW/baselines/$project.json" \
    --sha256 "$2" --supplement "$REVIEW/baselines/supplement-r4.json" \
    --supplement-sha256 "$SUPPLEMENT_SHA256" --trusted-root "$REFERENCE" \
    --trusted-generated "$CURRENT/$project-A" --controller "$CANDIDATE" \
    --candidate "$CANDIDATE/examples/$project" --generated "$GENERATED/$project-B" \
    --revision "$REVISION" --run-id "$RUN_ID-$project" --out "$OUT/review-$project"
}
compare_project inventory 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf
compare_project hello 246df98dd05ae785f83293a0a25add5ec852fcc0d2eda31a1bc4ff83261be5af
compare_project echo 07b3c396f7dd1f919c5313053d4a47b5a2db1a7aa4e982ad0ec67ee467d6e30c
```

## Hosted controls

A trusted operator checks the original and supplement pins independently.
From `out/build` in the isolated native guest after a successful sealed
Inventory proof, preserve the original authorization and use the exact
primary `RUN_ID`.

```sh
python3 -IB ../../toolchain/review/qualify.py inventory-ci "$RUN_ID" \
  --baseline ../../toolchain/review/baselines/inventory.json \
  --sha256 3232932f732b2789eb948478d8e5e20a6e4cfb8383c40dba9c25fa499c1176cf \
  --supplement ../../toolchain/review/baselines/supplement-r4.json \
  --supplement-sha256 "$SUPPLEMENT_SHA256"
```

For the ARM64 refusal rehearsal in the [original procedure](README.md)
use the framework source and `$CURRENT/inventory-A`. Add the two supplement
options above with absolute paths. Start each rehearsal in an empty
operator workspace. Its offline refusals cannot replace the hosted checks.

Inspect `summary.json`, `framework/original/review.{json,md}`,
`framework/reference/review.{json,md}` and the final `review.{json,md}`.
The first view preserves the protected differences and conservative
rejection under de28. The second authenticates the exact framework
reference. Only the final view compares the actual subject to this
reference. Its `UNCHANGED` output requires exact equality. All three
remain linked by the original baseline digest, supplement digest,
active baseline digest, measured source revisions and subject digests.
Retain the denial evidence and the real full-program proof separately.
A changed application or altered permission cannot use this mechanism
to gain a decision.
