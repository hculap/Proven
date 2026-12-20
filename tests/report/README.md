# Appendix C report checks

Run [validate.py](validate.py) on a direct, intact command or release run folder. Use the isolated validation environment created by [toolchain/validator.sh](../../toolchain/validator.sh). Its locked jsonschema package checks the Draft 2020-12 [schema](../../schemas/report-v1.json).

```bash
"$VALIDATOR/bin/python" -IB tests/report/validate.py "$APP/out/$PROVEN_RUN_ID"
```

The verifier remeasures the JSONL and input sidecars, checks the Markdown rows and evidence links, recomputes input digests and required sets, and checks the published and tested executable identities against recorded actions. Keep original file names and directory identity. The report can legitimately record a rejection. A successful validator exit describes consistency of these views. The trusted controller separately establishes provenance, freshness, actual execution, approval and acceptance.

For a rejected or mixed ID the CLI can issue a fresh refusal directory. Follow the returned `data.refusalRoot` relative to the application. This records the contested subject ID without replacing any of the original evidence.

## Offline controls

The Rust fixture is explicitly rejected, contains an artificial open-goal diagnostic and cannot supply any proof decision. The validator exercises negative cases including field deletion, unknown fields, forged success, malformed statuses, unsafe links and altered schema versions.

```bash
root=$(mktemp -d)
(
    cd tools/proven
    cargo test --locked --offline --lib report::
    PROVEN_REPORT_FIXTURE="$root/refusal" \
        cargo test --locked --offline --lib -- --exact --ignored report::tests::refusal_for_validator
)
"$VALIDATOR/bin/python" -IB tests/report/validate.py --refusal-fixture "$root/refusal"
```
