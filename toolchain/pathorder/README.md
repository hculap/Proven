# Ordered path captures

This disposable general-v1 project exercises the SDK with a GET route whose
template order differs from lexical order. The first capture, `z`, is an
unsigned 64-bit integer. The second, `a`, is a signed 32-bit integer.
The handler returns both values. The Rattle postcondition equates the output
to the typed arguments. The AnTT reply law moves their range evidence from
path order to object field order. The protected application examples and
their policies play no role in this build.

The [workflow](../../.github/workflows/pathorder.yml) uses the read-only
operator checkout and the existing compiler and upstream library locks.
It generates two copies, checks the unmodified candidate against the
reference, and separately swaps just the path array in `instance.json`.
The comparison must reject that metadata at the concrete theorem binding
for operation `pair`. This is a binding check. Only the unmodified tree
goes to the native compiler.

The engine must execute the production theorem, test validation, verdict,
publication and native suites. The observer repeats the linked action audit
and verifies the published and verdict hashes before launch. The native
tests call the handler dispatcher and exercise both a matching and a
transposed typed candidate against the same path. Byte-level HTTP behavior
is tested on IPv4 loopback, including the served schema, distinct valid
orders, range limits and errors. The test log includes the live ELF digest
and raw exchanges.

On the reviewed revision, run the reader's offline unit controls with

```sh
python3 -IBS tests/pathorder/test_observe.py -v
```

After a successful hosted run, use its run number and full reviewed commit.
The destination must be new. The first command requires read access via
`gh`. Save the reported `receiptSha256` independently for later replay.

```sh
python3 -IBS toolchain/pathorder/recheck.py fetch "$RUN" "$COMMIT" "$DEST"
python3 -IBS toolchain/pathorder/recheck.py offline "$DEST" "$RECEIPT_SHA256"
```

The reader checks the operator, input manifest, archive and logged choices.
It neither runs the downloaded product nor loads Python from the capture.
The authenticated `measurement.json` lives in the destination. The original
archive is `original/pathorder.tar.zst`. Under `review/evidence/pathorder/`
the key files are `{before,swapped,after}.report.json`, `link/engine.json`,
`wire/events.jsonl` and `summary.json`.
