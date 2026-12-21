# Model-free Inventory replay

This is the extension half of [clean reproduction](reproduce.md). It requires a submitted, successful original attempt. Keep the original credentials, model, transcript and evaluator outside the replay. Use a protected operator checkout and the original signed R8 descriptor. The network-facing transport exchanges only the reviewed assignment, files, commands and results. The [offline adapter](../../toolchain/trials/t13/README.md#replay) verifies the grant and submitted bytes. This procedure never calls `measure.py` or starts an agent.

This R8 procedure applies only if that candidate has an independently authorized, successful T13 session. The [failed R7 trial](../evidence/eligibility-r7/README.md) cannot be used. The recorded participant files must come only from the same signed assignment and SDK.

## Export the original once

Set `ORIGINAL` to the absolute archive directory produced by [archive.py](../../toolchain/trials/archive.py) with `--retain-expanded`, `AUTH` to the authenticated SHA-256 of `authenticated.json` and `SNAPSHOT` to the issued directory name of the final participant snapshot. The snapshot digest covers the sorted path-to-digest map including its final newline. The submission digest covers the path-to-text map. Verify both. These values come from separate reviews of the closed trial.

In the original trusted controller checkout, export to a fresh directory. Compare every exported file with the submitted snapshot. Record the original receipt and projection digests. Audit the entire diff, including the participant's tests, for semantics and public disclosure before authenticated publication.

```bash
set -euo pipefail
set -C
umask 077
WORK=$(mktemp -d)
T=toolchain/trials
python3 -IBS "$T/independent.py" original --archive "$ORIGINAL" \
  --authenticated-sha256 "$AUTH" --snapshot "$SNAPSHOT" \
  --out "$WORK/original" >"$WORK/export.json"
RECEIPT=$(jq -er .originalSha256 "$WORK/export.json")
PROJECTION=$(jq -er .projectionSha256 "$WORK/export.json")
echo "$RECEIPT  $WORK/original/receipt.json" | sha256sum --strict -c -
echo "$PROJECTION  $WORK/original/projection.json" | sha256sum --strict -c -
```

Publish those exact files under `original/` inside the original approval directory at a reviewed controller commit. Include only `receipt.json`, `projection.json` and the entire `diff/`. A later reviewer may use the already published reviewed files. Do not copy the worktree or edit the submission, generated files, tests, external policy, witnesses or controller for the participant.

## Register a distinct clean run

Use the original assignment for `APPROVAL` (repository-relative approval directory), `SUBJECT` (prerequisite digest), `POLICY` and `REVIEW` (pre-start policy and review digests). Set `SOURCE` to the full reviewed controller commit with the original export present. Set `SDK` to the absolute path of the [checked public descriptor](reproduce.md#start-in-a-second-checkout). Retrieve the complete append-only queue history. Replace none of the original IDs.

```bash
git clone --no-checkout https://github.com/hculap/Proven.git "$WORK/source"
cd "$WORK/source"
git switch --detach "$SOURCE"
test "$(git rev-parse HEAD)" = "$SOURCE"
test -z "$(git status --porcelain --untracked-files=all)"
git fsck --connectivity-only --no-dangling
diff -r "$WORK/original" "$APPROVAL/original"
ref=refs/heads/ci/proven-studies
previous=$(git rev-parse refs/remotes/origin/ci/proven-studies)
test "$previous" = "$(git ls-remote origin "$ref" | cut -f1)"
python3 -IBS "$T/independent.py" replay --source "$SOURCE" --previous "$previous" \
  --approval "$APPROVAL" --subject-sha256 "$SUBJECT" \
  --policy-sha256 "$POLICY" --review-sha256 "$REVIEW" \
  --sdk "$SDK" --sdk-sha256 eaafe72ff54eca6f9be726e9ef308f1774b134fa1ce623493ba1dd6025c60704 \
  --original-sha256 "$RECEIPT" --out "$WORK/register" >"$WORK/register.json"
C=$(jq -er .control "$WORK/register.json")
PIN=$(jq -er .ticketSha256 "$WORK/register.json")
TRIAL=$(jq -er .trial "$WORK/register.json")
TICKET="$WORK/register/ticket.json"
echo "$PIN  $TICKET" | sha256sum --strict -c -
test "$(git rev-parse "$C^1")" = "$previous"
test "$(git diff --name-only "$SOURCE" "$C")" = policy/assessments.json
jq -e --arg id "$TRIAL" '.assignment.trials[$id] |
  .task=="T13" and .profile=="t13-replay" and .exercise=="reproduction" and .client==null' "$TICKET"
git show "$C:policy/assessments.json"
```

Only the authorized operator submits the reviewed ticket to the protected queue. Start the model-free command transport promptly. Let it complete even on a refusal and keep its failure logs. If a failure stops a shell sequence, preserve the original session and fetch the corresponding archive without repeating the trial.

```bash
git push origin "$C:$ref"
python3 -IBS "$T/exercise.py" run --ticket "$TICKET" --ticket-sha256 "$PIN" \
  --trial "$TRIAL" --files "$WORK/register/files.json" --out "$WORK/session"
gh run list --repo hculap/Proven --branch ci/proven-studies --commit "$C" \
  --json databaseId,headSha,workflowName,status,conclusion
```

Use `RUN` for this new workflow ID. Registration and transport alone establish no result. Collect after the runner has preserved and sealed the evidence.

```bash
gh run watch "$RUN" --repo hculap/Proven --exit-status
python3 -IBS "$T/archive.py" --ticket "$TICKET" --ticket-sha256 "$PIN" \
  --run "$RUN" --trial "$TRIAL" --session "$WORK/session" \
  --out "$WORK/archive" --retain-expanded
sha256sum "$WORK/archive/authenticated.json"
```

Review every command exit and both sets of strict records. Run [independent extension tests](../../toolchain/trials/extension/README.md) and [compare the two pairs](../../toolchain/adjudication/README.md#four-immutable-run-descriptors). A shared CLI status, a development build, matching source alone or a new model attempt cannot substitute for this replay.
