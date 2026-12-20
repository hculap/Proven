# Evidence for the reviewed Inventory, Hello and Echo rules

The [independent comparison](REVIEW.md) and its [operation map](input-output.json) cover these three applications. They connect the [owner's reviewed intent](../../reviews/intent-v1.md) and [approval scope](../../reviews/owner-decisions.md) to source bytes, generated definitions, full verification, exercised decisions and policy controls. Read the historical comparison findings alongside the subsequent technical review. These records grant no extension permission. The measured submissions and their replay require separate assessments.

## Recheck the starter on loopback

[Run 50635556971](https://github.com/hculap/Proven/actions/runs/50635556971) at `081a7124fed38fb768719a0a4abb4207e4197d2b` acquired the published Hello program from [50614989754](https://github.com/hculap/Proven/actions/runs/50614989754). The digest `14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e` matches the two signed SDK exercises in the [review](REVIEW.md). The [measurement](hello.json) pins the authenticated download and all member hashes. The [nine observations](hello-observations.json) include unknown and repeated fields, an empty query, wrong methods, an extra segment and the successful responses. This is execution evidence for HTTP.

With GitHub read access and the above revision available in the local Git history, run these commands from the repository root.

```sh
set -eu
d=$(mktemp -d)
python3 -IBS toolchain/review/hello_observations.py "$d/worker"
cmp "$d/worker/authenticated.json" docs/evidence/intent-r6/hello.json
python3 -IBS tests/intent/hello.py audit "$d/worker/review/evidence"
```

Both audits must print `MATCH SI01_HELLO_HTTP_ONLY 9 4f7f54829ec5365d0f820549a27873515244d14415bb50661b070e12974c06e7`. The audit reads saved transcripts and runs no executable from the archive.
