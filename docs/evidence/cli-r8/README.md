# R8 standalone CLI evidence

[CLI attempt 50761926535](https://github.com/hculap/Proven/actions/runs/50761926535)
ran at `7dde37421827058d57ae24aa291c838d573a4dab`. The independently acquired
[record](50761926535.review.json) has SHA-256 `b18b17ab749b6a6e1fbeca6ef3f383ddee6f37cc6e7f26b1d5be280c2582109e`
and binds the GitHub ZIP and inner archive. Reacquire from the clean signed
source into a new absolute location.

```sh
python3 -IB toolchain/cycle/measurement.py cli 50761926535 \
  7dde37421827058d57ae24aa291c838d573a4dab "$CAPTURE"
```

The CLI acceptance observation covers the diagnostic controls. Its reuse
summary is not evidence that a fresh full-program verdict executed for
the protected baseline. That baseline requires its own CI record.

## Refusals and failures

The first, base-only reader refused this capture with exit 2 at the
operator record check. The standalone operator selects
`reviews/inventory.json`. Protected CI selects
`reviews/inventory-ci.json` and an associated different schedule. The
[additional observer](../../../tests/refusal_audit/standalone.py)
requires the requested role, all four fixed rule and schedule identities,
the measured grant and member index. It checks the original assertion
syntax tree, allowing only the lookup of the standalone rule.
Supplying the opposite role failed. The original reader remains unchanged.

Retain the [T12 paths](../../../tests/refusal_audit/README.md) under
`RECORDS` using `pilots/json/final/bundle/reviews/inventory.json`
for the standalone run. Set `POLICY` to the matching T11 archive from
`$CAPTURE/review/evidence/cli/private/outside/p-7668945eaae8971552ff812b113c336e/T11/policy.tar.zst`.
Run the supplemental observer from efa8e10 or its reviewed successor.

```sh
set -euo pipefail
REVISION=7dde37421827058d57ae24aa291c838d573a4dab
POLICY_SHA256=628b4ee4fe0b81b81e6a5ec4ba802ede37fd28a11cf2789aaaa329b876e15c6c
INDEX_SHA256=922fe6bc2d6ead8cc21410b8ca99a0e3401c8ef41b9a6ee0cfe97c6d0dcc4eac
python3 -IBS tests/refusal_audit/standalone.py --self-test
python3 -IBS tests/refusal_audit/standalone.py --role cli "$POLICY" "$RECORDS" \
  --revision "$REVISION" --policy-sha256 "$POLICY_SHA256" --index-sha256 "$INDEX_SHA256"
```

The [independent comparison](standalone-cli8.json) matched all 51
first-stage refusals and four in-run failures. See the [case mapping](crosswalk.json),
[raw command cross-check](transcript.json) and [diagnostic review](final.json).
The transcript review includes all 68 T12 cases. It separately reconciles
the deliberately induced timeout, malformed input, reported V03 balance
obligation, witnessed exact-stock mutation and mixed-evidence refusal.
The records describe the standalone R8 source only.
