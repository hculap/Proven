# Unsigned engineering measurements

Independent review of nonparticipant x86 guest captures. No compiler, application, or archived helper ran during the review. The provisional host used authenticated older SDK components and an unsigned inventory. Each result here is engineering evidence only. Preserve the individual source versions and failed jobs.

For the full archives below, the signed-candidate transport reviewer supplied an authenticated.json digest. I checked the digest, the referenced pilot.sha256 and file identities, then used the independent developer replayer on complete captures. The incomplete captures support only named observations. See the separate pins map for exact IDs.

| GitHub Actions run | Suite | Result and boundary |
| --- | --- | --- |
| 50786531189 | Checks | Guest failed. The first deliberately broken proof produced a verifier error instead of an actionable goal. Of 2,144 native cache debug lines, 2,143 entered the sidecar. The excluded lazy-load line reported 888 of 25 items. No repair or MCP control was completed. |
| 50787142386 | Dev | Replay 0. One supervisor, automatic replacements with checked native services on generations 1, 2 and 4, explicit OPEN_GOAL on 3, observed shutdown. |
| 50787297696 | Strict | Replay 0. Three independent full proof and publication chains covering cold, repeat and repair. Broken proof rejected, stale dependency refused. |
| 50787958558 | Background | Guest failed after the initial strict success. The broken job failed on the same unexpected lazy-load line, with 2,555 of 2,556 native debug lines projected. I checked the initial strict job and 124 poll records across both jobs. Cancellation, replacement and other later controls were not reached. |
| 50792167983 | Checks | Replay 5. All 10 native trial records reconciled. The 8 warm edit and repair calls completed with the expected diagnostic and recovery behavior. Both first unfiltered MCP calls exceeded five seconds. |

## Direct module observations

The last checks run binds the changed answer to the authored proof module and generated theorem module. The filtered break and both repairs identify the dependent answer in the native elaborator trace. Each of these three isolated transitions retained four unrelated prerequisite modules. The unfiltered break also changed the filter, so that transition supports an observation of both modules rebuilding and a stable prerequisite hit, without a separate cause claim.

The first offline reader expected the same source-change reason in both directions. The recorded repair instead took the pinned checker’s prior-refusal branch before source comparison. The corrected observer requires exactly one preceding rejected answer and the explicit one-declaration refusal, with the consumer still reporting that answer as changed. Filtered repair reused the earlier valid proof and consumer group records during re-elaboration. These observations distinguish module invalidation from per-group recomputation. No diagnostic observation counts as a strict verdict.

## Timing

For 50792167983, the original cold call lasted 235.926096474 s, the unedited filter priming call 5.551190808 s. The first unfiltered MCP edit and repair calls measured 5.079791343 s and 5.223684399 s on the request itself, 6.015231876 s and 6.164274882 s including startup, and 6.019070711 s and 6.168456963 s from edit. Those are six overlapping misses among 16 warm edit and repair measurement windows. The priming call is reported separately because it does not change a function. Source of exact clocks is evidence/result/measured.json rederived from events.jsonl. Supplementary phase estimates in 50792167983-breakdown.json use wall clock differences alongside request clocks and must not replace the measured latencies.

## Recheck

Use a verified private archive path as PILOT and the exact authenticated.json hash as PIN. Run from a reviewed checkout with the same guest files. Replay uses only the inert evidence and independently installed observer code.

```bash
printf '%s  %s\n' "$PIN" "$PILOT/authenticated.json" | sha256sum --strict -c -
(
  cd "$PILOT/checked"
  printf '%s  pilot.sha256\n' "$(jq -r .manifestSha256 ../authenticated.json)" | sha256sum --strict -c -
  sha256sum --strict --quiet -c pilot.sha256
)
D="$PILOT/checked/developer-pilot"
E="$D/evidence"
python3 -IBS tests/sdk/developer/audit.py \
  --state "$D/state" --out "$E/result" --suite "$(jq -r .suite "$E/summary.json")" \
  --controls "$E/controls" --plan-sha256 "$(jq -r .planSha256 "$E/summary.json")" \
  --manifest "$E/unsigned-inventory.json" \
  --manifest-sha256 "$(jq -r .pilotInventorySha256 "$E/summary.json")" \
  --sdk-lock "$E/sdk.lock.json"
```
