# R8 Voting observations

The [independent agent](https://github.com/hculap/Proven/actions/runs/50772151871/job/156677352174) submitted the application under the [published brief](../../trials/r8-voting/G7/) and [frozen schedule](../../trials/frozen/r8-voting.json). The original session ran diagnostic checks. It did not issue a strict decision. The [primary](https://github.com/hculap/Proven/actions/runs/50779177338/job/156700922471) and [clean replay](https://github.com/hculap/Proven/actions/runs/50779177338/job/156709426294) ran separately against exactly the submitted source and the [signed R8 SDK](../sdk-r8/descriptor.json).

The [technical review](REVIEW.md) checked both worker inventories and the measured submission. The [projection](observations.json) preserves the two run IDs, OpenAPI, executable, strict record and report hashes. Its SHA-256 is `808f83efc56f114ab9aaa49f4b5ea4205111e600e12cc57cde7f6b461c476dff`. It reports `SUBMITTED_SOURCE_MATCH` and an empty `measuredStrict` list.

The original collection was made from clean evaluator `e36b63e2d86f93613e3baf08b4e5f0ee78847423` with the signed submission and accepted policy already authenticated. Use the [observer instructions](../../../toolchain/trials/assess/README.md) to prepare the ticket and archives outside that checkout. The collection SHA-256 is `bc7f5ac31f09b16fad2f1c8a0176988464ee2a2c83c613acad1dcc1040a6faea`. The following commands assume `D` holds those originals at the recorded relative paths.

```bash
set -euo pipefail
B=$D/assess-r8/batch1
S=$D/series-r8/vote
python3 -IBS toolchain/trials/assess/collect.py \
  --ticket "$B/ticket.json" --ticket-sha256 ac052e863de16f93ef286e56ed9d166dbe1c355d9f6404aba9967fdce5b1db83 \
  --run 50779177338 --trial 8e9d94b69a958e82f464ea61781c612a \
  --out "$B/results/G7" --relative-to "$D" --keep-raw --full
python3 -IBS toolchain/trials/assess/join.py --collection "$B/results/G7" \
  --collection-sha256 bc7f5ac31f09b16fad2f1c8a0176988464ee2a2c83c613acad1dcc1040a6faea \
  --capture "$S/post/G7/capture" --measured "$S/archives/G7" \
  cf132261f729dec7d0e7d138b5add2d779ed809dad69c1be121d4393c50365f6 \
  --out "$B/results/G7/reconciliation.json"
```

Keep the installed source, authorization and measurement histories separate. The [developer release hold](../../DEVELOPER-ACCEPTANCE.md) excludes this historical candidate.
