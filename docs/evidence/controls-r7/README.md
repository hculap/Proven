# R7 decision controls

The [prepared workers](https://github.com/hculap/Proven/actions/runs/50646451915) and [installed worker](https://github.com/hculap/Proven/actions/runs/50650343600/job/156290251020) used source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. These observations cover their own entrypoints. Protected CI, application-agent assessments and the release operator each have independent decisions.

## Prepared CLI and MCP

The [independent review](prepared-review.json) matched all 12 groups against [the pinned selection](prepared.json). It counted 368 calls. Of 970 checker requests, the controllers consumed 891 responses. The harness deliberately withheld the other 79. It preserved the refusal on each loss. The CLI hash in the prepared environment is `391c4d4a18dd6d99396cbc4b6292109f18f60c26b025e6ee584a0c4b1c5239bc`. The 261 covered product files agree. The workers used two distinct machine inventories under the same Ubuntu image label. Both inventory digests and the per-group mapping are in the review. No equivalence of the two machine inventories is assumed.

Use a full checkout with the authenticated control source and the pinned readers. Run the fetch with GitHub Actions read access. Verify in an isolated offline environment retaining the Git objects, ordinary system tools and the downloaded files. The process reads raw bytes without launching a participant program.

```bash
set -euo pipefail
umask 077
scratch=$(mktemp -d)
python3 -IBS tests/decision/reacquire.py --release r7 fetch "$scratch/selection"
python3 -IBS tests/decision/reacquire.py --release r7 verify "$scratch/selection" >"$scratch/replay.json"
python3 -IBS tests/decision/reacquire_checks.py --release r7 "$scratch/selection" "$scratch/replay.json" -v
```

The original full replay produced matrix `b8421fd24366f24b3e40e5f909de75652deabb22fc1314e0e1e849024b97645f`. Reacquiring all archives from GitHub produced index `d90e73da7ab4bdce9acda4ed0f4f48bbced647049c66a5f6219eab4fa5b3e1d0` and verified matrix `478e0d9d358bc3fb8c23658656a6948031b91606807f536d1034b0f9ca98091b`. The fresh acquisition has its own timestamps and corresponding metadata digests. Both observations match every pinned group, executable, job, archive, call, disposition and coverage result. The fresh checks also refused the R6 selection on the R7 report and an unrecognized selector. Omitting `--release` retains the [R6 procedure](../controls-r6/README.md).

## Installed SDK

The [public request](installed-ticket.json) contains the [signed R7 descriptor](../sdk-r7/descriptor.json). The [installed review](installed-review.json) checked the original 2,039 members and the installed CLI `2de7ae0921f1be4de74664062e041a10d3007b15ddec97df71d86ad5b6137072`. The worker observed 16 positive calls, 12 refusals with `SDK_PIN` when the checker was absent or swapped, and four refusals with `CHECKER_REJECTED` when the harness withheld checker results. It ran four additional parser checks. The unchanged sample returned PASS. The recovery experiment retained the same proved executable and refused the report after losing the required result. That refusal is part of the evidence.

From a trusted checkout including the installed controller, use a clean checkout of the [recorded source](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb) for the collector. Resolve the control through the protected queue before accepting the input.

```bash
set -euo pipefail
umask 077
STAGE=$(mktemp -d)
cp docs/evidence/controls-r7/installed-ticket.json "$STAGE/ticket.json"
TICKET_RECORD_SHA256=0e8ed6d55c069e876d5ebe5f5475094010756033726467aa7b25045d9323e97d
echo "$TICKET_RECORD_SHA256  $STAGE/ticket.json" | sha256sum --strict -c -
git clone --no-local --no-checkout . "$STAGE/source"
cd "$STAGE/source"
git remote set-url origin https://github.com/hculap/Proven.git
git fetch --no-tags origin refs/heads/ci/proven-installed-controls
git merge-base --is-ancestor 525a7af536ba85c695221055ba34b1464fd2ea50 FETCH_HEAD
git checkout --detach 7401ad6ebaa7fc51324fbec66a004ba59309ebcb
D=toolchain/install-checks/decision
python3 -IBS "$D/installed.py" collect \
  --ticket "$STAGE/ticket.json" --ticket-sha256 "$TICKET_RECORD_SHA256" \
  --run 50650343600 --job 156290251020 --out "$STAGE/results"
(cd "$STAGE/results" && sha256sum --strict --quiet -c pins.sha256)
```

Authenticate the fresh acquisition and follow the [offline replay procedure](../../../toolchain/install-checks/decision/README.md) with its own pins. The original replay digest is `2759d010d2ad04df8317c3fb9467daa827adb77718430b75569525a942f7d3a3`. A later acquisition cannot be substituted into the original receipt.

## Protected PR consumer

The [independent proof review](formal.md) traces the typed dispatch and acceptance theorems to concrete checked targets. The [diagnostic review](diagnostics.md) includes the raw CLI, MCP, validation and installed observations, including failed supplemental jobs.

[Required success 156278313051](https://github.com/hculap/Proven/runs/156278313051) covered the [R7 four-route PR baseline](../qualification-r7/README.md). The [separate negative control](https://github.com/hculap/Proven/actions/runs/50646620245) changed only the checker selection in the isolated control source. The [evaluator](https://github.com/hculap/Proven/actions/runs/50646620245/job/156278651302) rejected the wrong verdict before executing a candidate. The publisher recorded [failure 156278638621](https://github.com/hculap/Proven/runs/156278638621). The [external readback](external.json) on 21 December confirms active rules with no bypass. Main requires the strict Proven status from GitHub Actions app 15368. It also records the protected SDK tags and the effective queue rules. The separate installed-controls experiment relies on its authenticated source and artifact pins. No required status or append-only protection is claimed for its branch.

[Observer 50741840784](https://github.com/hculap/Proven/actions/runs/50741840784) independently consumed those [two decisions](ci/original.json) on the protected decision queue. Its [authenticated acquisition](ci/authenticated.json), [observation index](ci/review.json), [61 altered inputs](ci/controls/) and [publisher checks](ci/publisher.json) include missing and exchanged evidence and wrong publication digests. Both input inventories agree and the restored decision matches the positive control. This observer never writes a check, runs a candidate or reruns the checker. The original qualification supplies the real program executions. Release operator controls require separate authorization and evidence.

### Historical comparison

The second clean checkout issued another required check against the same source. The original live collector requires its own check to be current and visible. It should refuse the superseded selection. With authenticated read access, retrieve the original artifact and checks explicitly by ID. The [historical reader](../../../tests/decision/historical.py) matches the ZIP, compressed payload, 71 file digests, 61 controls, restoration and status identities. It cannot grant current authorization.

```bash
set -eu
d=$(mktemp -d)
gh api repos/hculap/Proven/actions/artifacts/17412722823/zip >"$d/observer.zip"
for id in 156278313051 156278638621
do
  gh api "repos/hculap/Proven/check-runs/$id" >"$d/$id.json"
done
python3 -IBS tests/decision/historical.py "$d"
```

### Live collection before the second check

The original acquisition required the observer's tracked policy and an authenticated reader able to inspect the rules and bypass list. The following records the procedure while the original result was still current.

```bash
set -eu
d=$(mktemp -d)
observer=25690d77ece9872a20f9389e9684f45ae68f3f61
git clone --no-checkout https://github.com/hculap/Proven.git "$d/source"
git -C "$d/source" checkout --detach "$observer"
(cd "$d/source" && python3 -IBS toolchain/decision_ci/collect.py \
  --control "$observer" --run 50741840784 --out "$d/observer")
pub=docs/evidence/controls-r7/ci
cmp "$pub/authenticated.json" "$d/observer/authenticated.json"
for item in original.json publisher.json review.json controls
do
  diff -r "$pub/$item" "$d/observer/payload/record/review/$item"
done
```
