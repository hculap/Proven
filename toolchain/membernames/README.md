# General-v1 JSON member-name diagnostic

The independent stateless fixture declares two required boolean members in distinct models. One identifier is 256 copies of ASCII k. The other is 257. Each typed handler must return its input unchanged. The application supplies a concrete validity and coverage witness for each handler. A separate scalar echo checks the existing byte limits on strings and enum values.

Every HTTP call to `/keys/257` is **observation only**. The reader records the actual status, response body, raw exchange and digest, with no configured answer. A completed workflow means the capture and the independent controls succeeded. It confers no decision about the member-name interpretation discussed in [the review](../../docs/reviews/r6/MEMBER-NAMES.md). The proof starts at typed input. A successful typed witness cannot establish that the HTTP reader reaches that handler.

The dedicated workflow collects a full native build, proof and publication record. A post-build Rust comparison checks the binding. The recorder measures the published ELF on loopback. The 256-letter route, schema, scalar value limits and rejection controls have fixed expectations. Use a clean checkout of the exact reviewed revision.

```sh
python3 -IBS tests/membernames/test_observe.py -v
python3 -IBS toolchain/membernames/recheck.py fetch "$RUN" "$COMMIT" "$NEW_DEST"
python3 -IBS toolchain/membernames/recheck.py offline "$NEW_DEST" "$RECEIPT_SHA256"
```

The offline command requires the independently retained digest of `measurement.json`. Inspect the wider calls under `review/evidence/membernames/summary.json` in `wire.records`. The adjacent `wire/events.jsonl` contains the exact requests, responses, PID and listener observations. A failed stage leaves its captured logs for diagnosis. Run the same fixture on any approved successor and preserve both results.
