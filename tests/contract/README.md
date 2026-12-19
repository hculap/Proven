# Independent declaration and OpenAPI checks

[T02 and T06 in the PRD](../../Proven-PRD.md#15-testing-and-verification-strategy) govern this package. The expected operation set, examples, statuses and schema bounds are transcribed in [openapi.py](openapi.py) from §§05, 07, 11.1 and C.1. [cases.py](cases.py) reads the original TOML examples from the hash-pinned PRD and prepares isolated declaration edits. Neither checker imports the framework, application, generator or reference model.

The [base](reference/base.openapi.json) and [extension](reference/extension.openapi.json) documents are independent, hand-authored **reference candidates**. Review and pin them in the trusted controller outside the application branch. A local file cannot confer approval. Never use these documents as generator inputs. The extension document specifies the expected public interface for §11.1. Only run extension acceptance against the agent's recorded changes.

## Prepare the validator

Use [the toolchain Python pin](../../toolchain/pins.env), a clean home and a fresh workspace. Python's standard library suffices for T02. [requirements.lock](requirements.lock) pins the T06 [OpenAPI validator](https://openapi-spec-validator.readthedocs.io/en/latest/python.html), JSON Schema validator and dependencies by version and wheel SHA-256. The lock lists each release's PyPI URL and license. The wheels containing native modules are lazy-object-proxy, pydantic-core, PyYAML and rpds-py. They are test dependencies. No wheel is distributed here.

Run from repository root on the isolated build host. Only the download step needs external access. Use an existing Python installation with venv and pip. Keep the wheel and environment records with the machine evidence.

```bash
set -euo pipefail
work=$(mktemp -d)
env -i PATH=/usr/bin:/bin HOME="$work" /usr/bin/python3 -I -m venv "$work/venv"
py="$work/venv/bin/python"
env -i PATH=/usr/bin:/bin HOME="$work" PIP_CONFIG_FILE=/dev/null "$py" -I -m pip \
  --isolated --disable-pip-version-check --no-cache-dir download \
  --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
  --dest "$work/wheels" --requirement tests/contract/requirements.lock
(cd "$work/wheels" && sha256sum *.whl) > "$work/wheels.sha256"
offline=(toolchain/offline.sh "$work" "$py" -I -B)
"${offline[@]}" -m pip --isolated --disable-pip-version-check --no-cache-dir install \
  --no-index --find-links "$work/wheels" --require-hashes --only-binary=:all: \
  --requirement tests/contract/requirements.lock
"${offline[@]}" -m pip check
"${offline[@]}" -m pip --disable-pip-version-check list --format=json > "$work/environment.json"
"${offline[@]}" tests/contract/test_oracles.py -v
```

[The self-tests](test_oracles.py) exercise the static expectations, example validation, negative controls and rejection of malformed evidence. They grant no T02, T06, T13 or release credit.

## Run T02

Supply the trusted adapter command after `--` as an argument vector. `GENERATOR_PROBE` below names the controller's executable for this interface. The controller must review it and its dependencies before allowing execution. The adapter calls the production generation and protection routines directly. It must never compile or execute these deliberately invalid fixture inputs.

```bash
"${offline[@]}" tests/contract/generation.py \
  --run-id "$RUN_ID" --profile "$PROFILE" --app "$APP" \
  --logs "$RUN_DIR/tests/generation" -- "$GENERATOR_PROBE" \
  > "$RUN_DIR/tests/T02.json"
```

The [harness](generation.py) appends `FIXTURE_DIR OUTPUT_DIR --profile base|extension --phase PHASE`. Both directories already exist. Each invocation gets a separate HOME, temporary directory and Python hash seed. The adapter must keep inputs unchanged and print one JSON object with a `diagnostics` array matching Appendix C. Use an empty array on success. Write logs to stderr. Spans use relative `path`, one-based `line` and `column`, and exclusive `endLine` and `endColumn`. Give the faulty token or declaration as the primary location. Each negative case runs twice to compare the phases, codes and spans. A generic nonzero exit earns no credit.

| Phase | Supplied files and check | Required adapter exit |
| --- | --- | --- |
| `declaration` | `api.toml` only. Parse and validate names, keys, types, bounds, contracts, templates and overlap before comparing with the protected manifest. Valid symbols and identical cross-method templates are positive controls. | 0 or 2 |
| `body` | `body.rt` only. Exercise the single-block lexer and allowed syntax, including literals, comments and shadowing. No type check. | 0 or 3 |
| `assembly` | `header.rt`, `body.rt`, `footer.rt` and `assembled.rt`. Check the block and the exact trusted context against the assembled bytes. Report changes at `assembled.rt`. | 0 or 3 |
| `generate` | A copy of the complete app. Run the generator in isolation, including the controlled range fixture below. Keep all generated data in OUTPUT_DIR. | 0 |
| `policy` | A copy of the app with either the original PRD declaration or the single range change. Compare with the external protected declaration. | 0 or 3 |

The **generation** result includes `ir.json`, `sources.json`, `bindings.json`, `openapi.json` and the assembled §12 tree. The IR's `operations` array is sorted by `operationId`. Each record supplies `method`, `segments`, `path`, `query`, `body`, `responses`, `access`, `symbol` and `claims`. Put positions in `sources.json` and cover route headings in `api.toml`. Bind every route including `openapi` in `bindings.json`. T08 separately checks actual call symbols and execution.

The harness compares the entire generated file set across directories, then compares semantic IR and OpenAPI after reordering. An isolated fixture changes only `Quantity.max` to `999983` ([case definition](cases.py), implementing §07's propagation test). Check the new bound in the generated Rattle and AnTT sources and every affected OAS property, including the query in the extension. These checks cover propagation. V07 and the independent execution tests check behavior. The policy phase must reject this unreviewed change. Retain the fixture, output, stdout, stderr, argv, input and output hashes and exit code in each attempt directory.

## Run T06

Run the [independent wire suite](../wire/README.md) on the verified production ELF first. Supply the actual captured HTTP body and the exact source file embedded into the verified module. `TRUSTED` is the separately pinned reference checkout. The controller provides the profile and run identity.

```bash
"${offline[@]}" tests/contract/openapi.py \
  --run-id "$RUN_ID" --profile "$PROFILE" \
  --document "$RUN_DIR/openapi.json" \
  --reference "$TRUSTED/tests/contract/reference/$PROFILE.openapi.json" \
  --embedded "$MODULE/app/src/openapi.json" \
  --http-body "$RUN_DIR/tests/wire/T06/openapi.http.json" \
  > "$RUN_DIR/tests/T06.json"
```

The checker reads `wire.json` from the capture root, matches the run ID, profile, document digest and body path, and records the production ELF digest for comparison by the controller. It checks every byte, validates [OAS 3.1.0](https://spec.openapis.org/oas/v3.1.0.html) with the pinned V31 class, and checks each example against its expected value and JSON Schema. External references are forbidden. This profile uses local model references, inline closed error schemas and sorted required fields.

The operation-level `x-proven-contract-ids` array contains only the stable V IDs from §C.1. Health has an empty list. The root `x-proven-wire-profile` contains `name`, `limits` (`headerBytes`, `bodyBytes`, `receiveSeconds`, `sendSeconds`), `http`, `path`, `query`, `body` and `preDispatchErrors`. The latter maps HTTP status strings to the allowed pre-domain error codes. See §05.2–05.3 for decision order and §07.2 for the required status sets and serialization.

Two isolated edits exercise the independent detectors. Weakening the receipt range must fail schema comparison. Changing only the health description must pass structural checks and fail reference comparison. Also run `proven openapi --check` with an edited copy in the CLI tests to verify product-side detection.

Both checker commands emit one JSON result. Use `--run-id` or `PROVEN_RUN_ID` and ensure they agree. Exit meanings follow §07.1 for success (0), usage (2), stale identity (3), a failed expectation (5) or tool error (6). Keep raw logs and these results under the same controller-owned run. The controller separately enforces immutable inputs, provenance, run isolation, ELF identity, completeness and release gates.
