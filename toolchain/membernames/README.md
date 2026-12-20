# General-v1 JSON member-name diagnostic

The independent stateless fixture declares two required boolean members in distinct models. One identifier is 256 copies of ASCII k. The other is 257. Each typed handler must return its input unchanged. The application supplies a concrete validity and coverage witness for each handler. A separate scalar echo checks the existing byte limits on strings and enum values.

Every HTTP call to `/keys/257` is **observation only**. The reader records the actual status, response body, raw exchange and digest, with no configured answer. A completed workflow means the capture and the independent controls succeeded. It confers no decision about the member-name interpretation discussed in [the review](../../docs/reviews/r6/MEMBER-NAMES.md). The proof starts at typed input. A successful typed witness cannot establish that the HTTP reader reaches that handler.

The dedicated workflow collects a full native build, proof and publication record. A post-build Rust comparison checks the binding. The recorder measures the published ELF on loopback. The 256-letter route, schema, scalar value limits and rejection controls have fixed expectations. Use a clean checkout of the exact reviewed revision.

```sh
python3 -IBS tests/membernames/test_observe.py -v
python3 -IBS toolchain/membernames/recheck.py fetch "$RUN" "$COMMIT" "$NEW_DEST"
python3 -IBS toolchain/membernames/recheck.py offline "$NEW_DEST" "$RECEIPT_SHA256"
```

The offline command requires the independently retained digest of `measurement.json`. Inspect the wider calls under `review/evidence/membernames/summary.json` in `wire.records`. The adjacent `wire/events.jsonl` contains the exact requests, responses, PID and listener observations. A failed stage leaves its captured logs for diagnosis.

## Separate comparison following the [identifier decision](../../docs/reviews/r7-member-names.md)

Preserve the two failed builds [50643193228](https://github.com/hculap/Proven/actions/runs/50643193228) and [50643488104](https://github.com/hculap/Proven/actions/runs/50643488104). Both reached the application theorem check. The compiler rejected the single 10,206-byte OpenAPI literal. Neither produced a wire observation. The unchanged schema has SHA-256 `c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116`. Both sides of the comparison need the same reviewed large-schema generator.

Run the dedicated workflow on two reviewed source commits. The sole selector is the exact line in [reader.txt](reader.txt). The controller pins the product and historical reader digests in [reader.py](reader.py). The historical fixture sits outside the project. Its source is `runtime/src/json/reader.rt` from `0463da418defa3c56dfe783b14590f1f40a24428`.

1. Select `historical-control`. The guest replaces only the copied reader in its disposable module, before computing the input map or building the proofs. This is a new control build with the earlier reader. It carries no release credit for the earlier revision.
2. Select `production` on a separate commit. Leave the generated project, fixture, generator, observer and runtime unchanged. This branch uses the product source as committed.
3. Use `recheck.py` above on each commit and retain both original archives, measurements and role records. Inspect `review/evidence/membernames/reader.json` and the proof sources. The control must differ from production only in that one staged source.
4. Run the independent comparison with the two exact revisions and authenticated receipts.

```sh
python3 -IBS -m unittest discover -s tests/membernames -v
python3 -IBS tests/membernames/compare.py \
  --before "$CONTROL_DEST" "$CONTROL_RECEIPT_SHA256" --control-revision "$CONTROL_COMMIT" \
  --after "$PRODUCT_DEST" "$PRODUCT_RECEIPT_SHA256" --revision "$PRODUCT_COMMIT"
```

The comparison verifies both full request sequences and checks every reply. Exactly four of the 29 exchanges per run must change. The 257-letter literal, escaped spelling, false value and 1,024-byte body must move from 422 to 200 with the requested field and boolean value. The other exchanges must remain byte-identical. The wire result is always **TESTED**. It cannot certify the release or extend the typed proof to HTTP parsing.
