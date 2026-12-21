# Issuing the transferred trials

The operator selects a clean checkout after reviewing the signed evidence
and the owner decisions in the custody ledger. The developer permit must
pass in that checkout. Its result has no release credit. It requires the
original developer and clean baseline reviews and a separately bound
`iterationReview` for all [four iteration limits](../../docs/POC-ITERATION-SCOPE.md).
The [prior R9 hold](../../docs/trials/r9-admission-hold.json) is historical.
Neither it nor the earlier developer review can admit any participant.
Retain the original attempts, the amended hold and the same queue ancestry.

Continue using the [experiment procedure](../../docs/trials/experiment.md).
The following steps apply to the single new benchmark and separate Voting
study. T13 retains its [own procedure](../../docs/trials/t13-scope.md).
Keep the queue on the same origin. Fetch its first-parent history into
the reviewed checkout before each assignment.

1. For the benchmark, independently acquire and verify the two model-free
   AI04 and AI05 supplied-project refusals first. Publish the evidence in
   `docs/reviews/RELEASE-pilots.md` together with `RELEASE-pilots.json` in
   the source used by launch. The operator pins the separate reviewer,
   recorded decision and SHA-256 of that review. The schema and required
   bindings are in `registration.reviewed_pilots`. In the independent
   Markdown review include exactly one standalone line of the form
   `observationsSha256=HEX`. Compute it over the complete observations
   object with `toolchain.trials.channel.identity`. The identifiers, jobs
   and receipt pins must match the reviewed archives. Authenticate the
   reviewer and the captured evidence outside the proposed branch.
2. Run launch exactly once per campaign. Reconstruct the public schedule
   using `registration.projection(registration.projected(document))`.
   Inspect all registered inputs, approvals and client pack digests.
   Archive the projection under `docs/trials/frozen` and independently
   record its digest before requesting a ticket. Keep the clean launch
   checkout fixed at the controller revision.
3. Insert the exact projection on the protected queue using the commands
   below. The commit adds only `policy/trial-launch-GROUP.json` to the
   preceding queue commit. Its parent and file digest must be checked
   against the independent registration. The existing worker ticket is
   unchanged, so this step consumes no participant slot.

```bash
ref=refs/heads/ci/proven-studies
git fetch --no-tags origin "$ref"
previous=$(git rev-parse FETCH_HEAD)
python3 -IBS toolchain/trials/registration.py \
  --schedule "$SCHEDULE" --schedule-sha256 "$SCHEDULE_SHA256" \
  --projection "$PROJECTION" --projection-sha256 "$PROJECTION_SHA256" \
  --previous "$previous" > "$WORK/marker.json"
control=$(jq -er .control "$WORK/marker.json")
test "$(git log -1 --format=%P "$control")" = "$previous"
test "$(git diff --name-status "$previous" "$control")" = \
  "$(printf 'A\tpolicy/trial-launch-%s.json' "$GROUP")"
git show "$control:policy/trial-launch-$GROUP.json" | sha256sum
```

After the match, push the reviewed commitment and use the new tip as the
previous commit for the first batch. Keep benchmark batches contiguous.
Do not interleave unrelated worker tickets within that series.

```bash
git push origin "$control:$ref"
test "$(git ls-remote origin "$ref" | cut -f1)" = "$control"
```

The operator, local client and hosted worker all enforce the earlier
commitment. A batch advances by its full assigned count as soon as the
ticket reaches the queue. An interrupted or unstarted cell uses its slot.
Keep each first outcome. A projection change or repeated campaign is a
refusal. The projection omits assignments and is never placed in the
participant environment.

For T13, run the standard approved freeze, participant and replay phases.
The issuer and worker re-read the clean baseline, reconstruct the full
policy and validate the three individual signed-off statements. The owner,
verification reviewer and execution reviewer must be distinct. The replay
also rechecks the original receipt, participant ID and all projected files.
No other model request or preparation of an answer is authorized.
