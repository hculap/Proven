# R9 general-v1 declaration limits

**The R9 Rust parser accepted both boundary declarations and rejected both adjacent larger values.** This supplements the [generality review](REVIEW.md) with a new declaration-only observation. The [R4 record](../../REQUIREMENTS-MATRIX.md#L155) remains historical.

## Original observation

I rehashed `g7-limits-r9-1/result.json` and all 37 files in its log map. All 172 files listed in `inputs.json` matched the [driver's source selection](../../../toolchain/general-limits/run.py#L15-L24) and Git objects at [eb28db1](https://github.com/hculap/Proven/commit/eb28db19e760a4a5729c2cd87b154959b521aa1c). Only `REVISION` changed in the driver. Its reader copy matched. The unchanged [capture tests](../../../toolchain/general-limits/test_capture.py) recorded five passing checks. I read the records independently without running captured code.

| Subject | SHA-256 |
| --- | --- |
| Original result | `5d314d3c8b530e1b89847da2b1a09bbc6bced8089f547838b54eb1b4118cd501` |
| Input list | `3af654a88c4d7a2b4fde7b7a54e7d22302f5838275480ccd21ba2817132e89fa` |
| R9 driver | `e4c973b0d0ddafcd21c41a94073c7a6bf0eadbde7d8b076cf09c55e4fc8ce807` |
| Reader test log | `4821adb43eac1abd02eb262da62390a2097b3c253b7a02c5c393006438602d55` |
| Inspector, as recorded by the driver | `5518b882e9558c4a492f275bfc4cdbc2be3ad690ac5f9c64dfcaf8fce3f146ea` |

This local aarch64 run used an offline locked Cargo build. The temporary inspector was hashed before and after the cases by the driver. Its bytes were unavailable for independent remeasurement. The [inspector](../../../tools/proven/src/bin/proven-inspect.rs#L24-L62) calls the production parser with the [Echo catalogue](../../../examples/echo/policy/catalogue.json). The catalogue selects `general-v1` and the [parser](../../../tools/proven/src/manifest/validation.rs#L639-L658) checks the format and wire ID. The inspector accepts the profile argument but ignores its value.

I compared the [fixture transformations](../../../tests/general/boundaries.py) with the original [Echo declaration](../../../tests/general/api.toml), counted object levels starting at Probe and checked raw commands, process exits, responses and spans. Each fixture contained only `api.toml`. Expectations and example values stayed outside. All four inspector error streams and output directories were empty.

| Declaration | Exit | Diagnostic and one-based source span, end exclusive |
| --- | ---: | --- |
| List maximum 64 | 0 | None |
| List maximum 65 | 2 | `DECL_BOUND` on `model.Detail.marks.max`, line 11, columns 71–74 |
| Object depth 8 | 0 | None |
| Object depth 9 | 2 | Two identical `DECL_DEPTH` records on `model.Probe.stack`, line 23, columns 1–6 |

The [list cap](../../../tools/proven/src/manifest/validation.rs#L104-L114) and [depth check](../../../tools/proven/src/manifest/validation.rs#L583-L622) apply at declaration time. Both [model](../../../tools/proven/src/manifest/validation.rs#L218-L226) and [request-body](../../../tools/proven/src/manifest/validation.rs#L371-L383) validation visit the same field. The repeated diagnostic represents one rejected declaration. This observation supplies no native proof, server execution or HTTP result.

## Profile coverage

I found no missing type category under the [SDK requirement](../../POC-SDK-SCOPE.md#public-application-interface). The separate [Echo run](https://github.com/hculap/Proven/actions/runs/50800249767) binds the generated record, typed validator, response encoder and OpenAPI document to the [program evidence](pins.json). I checked its captured payloads against the [documented conversions](../../sdk/USER-GUIDE.md#declaration-reference) and [test cases](../../../tests/general/cases.py). Both signed and unsigned 32-bit and 64-bit extrema survived exactly. Adjacent out-of-range values failed. Other cases distinguished 256 and 257 decoded UTF-8 bytes, lists of 4 and 5 or 64 and 65 elements, booleans, enum labels, optional absence, nulls, duplicate decoded keys and nested objects. The HTTP over-depth case also violates its list element type. It cannot isolate the depth limit. HTTP remains TESTED.

I found no demo-specific dispatch in the shared runtime, generator, verifier rules, CLI or engine paths reviewed. The [starter comes from package policy](../../../tools/proven/src/host/policy.rs#L199-L260). The [stock precondition label](../../../tools/proven/src/generation/generality/dispatch.rs#L75-L88) uses the project invariant. The [Hello disclaimer](../../../toolchain/cli/inputs/claims/hello.json#L78) mentions a debit even though Hello is stateless. That wording is fixture metadata. The independent Voting trial remains outstanding.

## Reproduction

Use the [isolated development setup](../../../toolchain/general-limits/README.md#reproduce) with a read-only Git checkout containing R9, a writable reports mount and reviewed offline dependencies. Run from the repository root inside that environment. The original digest checks the retained observation. A fresh capture gets its own digest because command paths and build logs vary.

```bash
set -euo pipefail
export GIT_NO_LAZY_FETCH=1
rev=eb28db19e760a4a5729c2cd87b154959b521aa1c
reader=$(mktemp -d /reports/reader-XXXXXXXX)
git --no-replace-objects show "$rev:toolchain/general-limits/run.py" |
  sed "s/^REVISION = .*/REVISION = \"$rev\"/" > "$reader/run.py"
git --no-replace-objects show "$rev:toolchain/general-limits/test_capture.py" > "$reader/test_capture.py"
printf '%s  %s\n' e4c973b0d0ddafcd21c41a94073c7a6bf0eadbde7d8b076cf09c55e4fc8ce807 "$reader/run.py" |
  sha256sum --check
capture="$reader-capture"
python3 -IBS "$reader/run.py" "$capture"
digest=$(sha256sum "$capture/result.json" | cut -d ' ' -f 1)
python3 -IBS "$reader/test_capture.py" "$capture" "$digest"
```
