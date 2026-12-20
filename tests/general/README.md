# Independent general-v1 echo checks

[SDK scope G7](../../docs/reviews/sdk-v1.md#g7-framework-generality) requires testing the general wire types separately from the original application. [api.toml](api.toml) is a protected test input. The controller supplies an independently built, checked application whose `POST /echo` returns the input object. The only other route is the technical `GET /openapi.json`. This directory contains no service implementation or proof.

[expect.py](expect.py) states the declaration, fields, integer domains and errors independently. [cases.py](cases.py) supplies 218 HTTP requests with 50 successes and 168 rejections over 15 field and element paths. [test_offline.py](test_offline.py) checks these counts. Two additional downloads of the OpenAPI document surround the requests. The harness imports only other acceptance utilities in [tests/wire](../wire/README.md) and validator packages pinned for [T06](../contract/README.md#prepare-the-validator).

## Expected behavior

| Input | Expected response |
| --- | --- |
| Valid `Probe`, including `Detail`, arrays and optional `revision` | 200 with the same JSON structure, primitive types, values and array order. An absent optional field stays absent. Object key order and valid escape spelling may differ. |
| Malformed UTF-8 or JSON, including literal plus signs or leading zeros on numbers | 400 `invalid_json_profile` |
| Valid JSON outside general-v1 | 422 `invalid_input` |
| Invalid framing, routing, method, media or size | [PRD §05.2](../../Proven-PRD.md#052-http-profile-and-demonstrator-state) and the shared error codes in §05.3 |

The fixture checks every signed and unsigned 32-bit and 64-bit endpoint and both adjacent out-of-range values. Lexical cases cover negative zero, fractions and exponents, including inside arrays. Strings exercise control escapes, UTF-8, surrogate pairs, unpaired surrogate escapes, exact and excessive decoded byte lengths. In general-v1 the decoded string limit of 256 UTF-8 bytes applies to string values and enum labels. Object names must exactly match declared field identifiers after decoding. They count toward the 1,024-byte encoded body limit. See the [separate member-name controls](../../toolchain/membernames/README.md). Unpaired surrogate escapes have valid JSON token syntax but violate the profile. Encoded surrogate code points in raw UTF-8 are malformed. The object checks reject explicit null, unknown or missing fields, and duplicate decoded names in either object.

[openapi.py](openapi.py) checks the request and success schemas separately, including exact integer bounds, closed nested shapes, enum membership, optionality and list limits. It accounts for every operation, response variant and referenced component, rejects external references, and checks canonical bytes, shared wire metadata and stable-ID arrays under [PRD §07.2](../../Proven-PRD.md#072-programming-contract-and-openapi). The pinned OAS and JSON Schema validators check the document, supplied media examples and independent examples. JSON Schema `maxLength` counts code points. The wire probes independently check UTF-8 byte lengths. The harness waits for consumption of the first fragment before completing a split UTF-8 scalar or a split escaped surrogate pair.

## Offline controls and declaration inputs

Run from the repository root. Use the isolated T06 Python environment for `VALIDATOR`. These tests use a handwritten schema specimen and never run a server. They grant no application acceptance credit.

```bash
env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -B tests/general/test_offline.py -v
env -i PATH=/usr/bin:/bin "$VALIDATOR" -I -B tests/general/pinned_controls.py -v
env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -B tests/general/boundaries.py
```

[boundaries.py](boundaries.py) emits one JSON object per line for the controller's isolated declaration tests. Write only the UTF-8 bytes of `apiToml` to an isolated `api.toml`, check `sha256`, and exercise the real declaration checker. Capture the diagnostic, exit, logs and input identity. The controller retains `accept` and the positive `echoWitness` separately. Reject a generic tool failure as evidence of a specific limit. The list cases distinguish declared maxima 64 and 65. The depth cases distinguish 8 and 9 nested objects, counting the root as the first container. They isolate the declaration limit because the over-depth request in the main schedule also has a wrong list item type. Emitting inputs does not execute the declaration checks.

## Controller integration

Use only a trusted controller on the isolated Linux x86-64-v3 host. Supply the actual application declaration, generated document and independently authorized digest from the publication evidence. The controller checks the full proof, source bindings, generated files, common run identity and freshness before invoking the runner.

```bash
env -i PATH=/usr/bin:/bin "$VALIDATOR" -I -B tests/general/run.py \
  --run-id "$RUN_ID" --manifest "$APP/api.toml" --openapi "$RUN_DIR/openapi.json" \
  --elf "$CHECKED_ELF" --sha256 "$PUBLISHED_SHA256" --logs "$RUN_DIR/tests/general"
```

The optional `--port N` passes a decimal argument to the ELF. The default uses the application default on 127.0.0.1 port 8080. For an OpenAPI-only diagnostic replace `--elf` and `--sha256` with `--oas-only` and select a fresh log directory. The diagnostic returns `wire.status=NOT_RUN` and `completeWireCoverage=false`. A conflicting `PROVEN_RUN_ID` or existing evidence is rejected.

The runner writes one JSON result to stdout and stores `general.json` in the empty evidence directory. Live runs record launch identity, socket observations, every request and response in base64, and closure in `wire/events.jsonl`. The first downloaded document is stored at `wire/openapi.http.json`. Failures after evidence initialization include `failure.log`. Exit codes follow the test convention in PRD §07.1 with 0 for success, 2 for usage, 3 for stale identity, 5 for a mismatch and 6 for tool failure.

A successful live run can establish only the tested wire behavior of this fixture. The controller separately evaluates generation, binding, theorem instances U01–U04, mutation controls, the independent application trial, clean replay and release gates. This runner always reports `proofStatus=UNVERIFIED`.
