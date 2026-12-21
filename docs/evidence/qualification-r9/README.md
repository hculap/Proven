# Replaying the historical native review

The [independent review](REVIEW.md) concerns the Inventory **PR** at [eb28db19](https://github.com/hculap/Proven/tree/eb28db19e760a4a5729c2cd87b154959b521aa1c). This directory does not authorize an agent trial. The current [iteration limits](../../POC-ITERATION-SCOPE.md) apply. The private evidence includes the full run at `evidence/cli/work/project/out/p-21b7031c08083bacf24ea54077301c4b` inside the authenticated worker archive.

The [operator measurement](measurement.json) identifies the worker archive. The [check](prerequisites/check.json), [subject](prerequisites/subject.json) and [PR result](prerequisites/qualification.json) are distinct records. [Protection](protection.json) comes from the independently authenticated check observation [50852058484](https://github.com/hculap/Proven/actions/runs/50852058484) and covers the observed main ruleset and earlier positive and negative check executions.

## Additional offline checks

The retained [reader outputs](readers) contain aggregate observations from the original data. The four readers use only the standard library. The controller repeated them in a read-only namespace with no network. Each output compared byte for byte with the independent result. Never execute payload files. In an isolated operator workspace prepare the following layout from a verified clean source and authenticated archive, retaining the relative paths.

* `candidate/clean/` holds the exact source at the revision above.
* `base/measurement.json` and `base/qualified/prerequisites/subject.json` are copies of the corresponding published files.
* `base/worker/review/` contains the validated unpacked worker payload, including `checksums.txt` and `evidence/`. Require SHA-256 `00ac0f97271ebd11723ef3699c6d9c51f491228f4cf16c6f915530e9a8d8a8b9` on `qualification.tar.zst` first.
* `readers/` is a copy of the complete subdirectory here.

```bash
set -euo pipefail
(cd base/worker/review && sha256sum --strict --quiet -c checksums.txt)
for name in checker_projection unit_projection trace_projection sensitivity_read
do
  python3 -IBS "readers/$name.py" \
    b5ffe6d8aea83dfffc5eec0ac8e75db6ac6143da4b96b25c53e32ee41cafacbe \
    0e0517f8c6855e2ac050443408542c7f439ede4b2174ff956d27e089131719cd | cmp "readers/$name.json" -
done
```

Run `sha256sum --strict -c INDEX.sha256` in this published directory to check the review inputs and observations. The index covers content only. The signed SDK and production PR are separately identified in the [SDK results](../sdk-r9/README.md) and [native review](REVIEW.md). No imported capture can substitute for the successor's runs.
