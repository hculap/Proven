# R8 native decision consumers

The [prepared measurements](prepared.json) cover [12 workers](https://github.com/hculap/Proven/actions/runs/50761926432) at `7dde37421827058d57ae24aa291c838d573a4dab`. [Independent review](prepared-review.json) records the acquisition identities, CLI and guest inventories, all original reader controls, and the difference between withheld and consumed decisions. [Installed controls](installed.md) exercised the separately signed SDK. [Formal review](formal.md) records the scope of the application and decision proofs.

## Prepared CLI and both MCP transports

The independent review counted 368 calls covering 40 subjects. Of 970 checker requests, 891 had a consumed response. The remaining 79 were deliberately withheld. The refusal distribution was 47 at authorization, 20 at proof, one at strict acceptance and 11 at display. The call inventory contains 150 prerequisite calls, 77 positives, 31 missing and 31 swapped checker cases in addition to those 79. None of these counts is a release decision.

From a trusted checkout including the R8 selector, use a temporary directory outside the project. The [collector](../../../tests/decision/reacquire.py) downloads original artifacts, checks expected source identities, then rereads the selection offline.

```bash
set -euo pipefail
umask 077
scratch=$(mktemp -d)
python3 -IBS tests/decision/reacquire.py --release r8 fetch "$scratch/selection"
python3 -IBS tests/decision/reacquire.py --release r8 verify "$scratch/selection" >"$scratch/replay.json"
python3 -IBS tests/decision/reacquire_checks.py --release r8 "$scratch/selection" "$scratch/replay.json" -v
sha256sum "$scratch/selection/index.json" "$scratch/replay.json"
```

The coordinator's second acquisition using selector `a8d0576f9df7587d4ed5866a8f45da0bf50b506292c25526b3a9aacbe39c48ef` passed all three test methods. Selection SHA-256 was `92d498998083adcfc5bb0ea816df4b89174dfb4e3b629adb0a2ac328b1967cc2`, replay `7cd82a5b7333cc83080a7e2f8bca851f68464b0f02cf6dcf42ff663661feab50`. The independent reader used its own externally pinned selection and recorded its own source hashes.

## Remaining scope

[External rules](external.json) capture the observed branch enforcement. The [protected observer](ci/REVIEW.md) was independently replayed. Isolated release consumers require separate evidence. The [developer release hold](../../DEVELOPER-ACCEPTANCE.md) applies independently. These R8 records cannot qualify a different candidate.
