# Admission policy preflight

This is a dedicated engineering exercise for SI02–SI03. Use a fresh guest
for each package. The approved [intent](../../../docs/reviews/iteration-intent.md)
and [trust requirements](../../../docs/POC-TRUST-SCOPE.md) define the scope.

## Inputs and run

The outer operator authenticates the GitHub-hosted assignment, distribution
and external SHA-256 values before these commands. Use `engineering` with
the unsigned distribution preflight manifest. Use `installed` with the
release manifest only after the external signature and installation checks.
Neither mode signs, downloads or authorizes anything.

Use the reviewed operator checkout. Compute the separate observer pin with

```bash
runner=toolchain/iteration/admission
/usr/bin/python3 -IBS "$runner/audit.py" --oracle-sha256
```

Set `oracleSha256` in the operator input to this output. It covers the
compact sorted map of staged basenames to SHA-256, including this
[guest wrapper](guest.sh). Use [controls.prepare](../controls.py) to
materialize both the Hello and admission snapshots from the authenticated
SDK. Retain the emitted plan hash as `PLAN_SHA`. Bind the session to
the current worker externally. The source run in the distribution manifest
identifies the package build and can differ from this worker.

Supply disjoint absolute paths outside `/mnt`. The two output directories
must start empty except for an empty `STATE/tmp`. Place the original
manifest outside the four directory arguments. Use the same clean hosted
markers as the other SDK guests and no credentials. From the repository root
on the selected GitHub-hosted Linux x86-64 worker, use

```bash
/bin/bash -p "$runner/guest.sh" \
  "$SDK" "$CONTROLS" "$STATE" "$RAW" "$MODE" "$PLAN_SHA" \
  "$MANIFEST" "$MANIFEST_SHA" "$LOCK_SHA"
```

The [guest entry point](../../../tests/sdk/admission_guest.py) checks
the actual SDK inventory, controls and operator scripts before and after
the exercise. A successful capture returns zero and records `CAPTURED`.
Retain failed attempts, including raw output, exit status, session and
failure log if available. A launcher failure may precede the session file.

## Independent replay

Keep the original manifest and lock, all of `CONTROLS` and `RAW`, and the
working tree through the first replay. The audit reads archived bytes only.
Run it from the pinned operator source with `SDK_LOCK` pointing at the
original `sdk.lock.json`. Store stdout and stderr separately outside `RAW`.

```bash
/usr/bin/python3 -IBS "$runner/audit.py" \
  --state "$STATE" --out "$RAW" --controls "$CONTROLS" --mode "$MODE" \
  --plan-sha256 "$PLAN_SHA" --manifest "$MANIFEST" \
  --manifest-sha256 "$MANIFEST_SHA" --sdk-lock "$SDK_LOCK" \
  --sdk-lock-sha256 "$LOCK_SHA"
```

The [reader](audit.py) compares the original input maps, submitted and
retained trees, private records, action transcripts and approval receipts.
Archive these paths under `STATE/guest` for repeatable replay.

- `my-api`, including all of `out`
- `previous` and `admission-controls`
- `cache/proven/KEY/records`, `cache/proven/KEY/latest` and
  `cache/proven/KEY/checker/requests` with the closed checker transcripts

The cache key derives from the guest application path and SDK lock.
`STATE/controller` must stay empty. The outer operator authenticates
retained files and compares the new audit output with the original.

The [admission cases](../../../tests/sdk/admission_review.py) require
eight exact `REVIEW_DRIFT` refusals using the installed Hello fallback.
They demonstrate policy enforcement. Verifier-level sensitivity to
contradiction, excluded equality and a missing branch remains open.
The three accepted views require fresh proof and publication evidence.
The single approved hole must give the named `OPEN_GOAL` without any
new publication. [Strict checker stages](../../../tests/sdk/iteration/policies.py)
require three receipts per success and two on the approved rejection.
A complete audit returns zero with `OBSERVED` and `releaseCredit: false`.
No HTTP, latency or release decision is made.

## Offline controls

```bash
/bin/bash -n toolchain/iteration/admission/guest.sh
/usr/bin/python3 -IBS tests/sdk/test_admission_review.py -v
/usr/bin/python3 -IBS toolchain/iteration/admission/test_offline.py -v
```
