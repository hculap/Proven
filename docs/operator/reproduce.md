# Reproducing the native candidate

Use these steps for R8. The [R7 comparison](../evidence/reproduction-r7/README.md) retains its own [exact procedure](https://github.com/hculap/Proven/blob/7dde37421827058d57ae24aa291c838d573a4dab/docs/operator/reproduce.md) and failure. The [R6 review](../reviews/r6/general.md) explains why that earlier rehearsal cannot serve as one member of the pair.

Use the [signed installation procedure](../evidence/sdk-r8/README.md) for a new application, the [Inventory walkthrough](../INVENTORY.md) for the service and the [Rattle bootstrap procedure](../../toolchain/README.md) to rebuild the compiler. This page covers the separate protected qualification and clean reproduction required by [T14](../../Proven-PRD.md#151-mutations-and-sensitivity-of-the-checks). It grants no permissions or results.

## Start in a second checkout

Use a new private directory for each pass. Keep the first directory or its authenticated archive separately. The selected subject here is `7dde3742`. Both base runs and the T13 prerequisite must bind that exact commit. The earlier [33b8dca run](../evidence/qualification-r6b/README.md) records the first protected success. It cannot serve as one member of this pair.

Work from a reviewed machine with Git, Python 3.12, jq, zstd, coreutils and an authenticated GitHub reader. The connected operator reads GitHub artifacts and checks. Only the isolated x86-64-v3 workers with AVX2 execute application builds and tests. They fetch the pinned compiler, library and checker before offline execution. Never use a developer cache or send model credentials to a test. Keep every output outside the checkout.

```bash
set -euo pipefail
set -C
umask 077
D=$(mktemp -d)
git clone --no-checkout https://github.com/hculap/Proven.git "$D/source"
cd "$D/source"
S=7dde37421827058d57ae24aa291c838d573a4dab
git switch --detach "$S"
test "$(git rev-parse HEAD)" = "$S"
test "$(git rev-parse HEAD^{tree})" = 483c0c1244a943ff13e2fb609c83dd53be8363ef
test -z "$(git status --porcelain --untracked-files=all)"
git fsck --connectivity-only --no-dangling
test "$(git rev-parse 'refs/tags/sdk-v0.1.7-r8^{commit}')" = "$S"
git show e1cc3f074ad3973c5d56b385baf94aa31a685b99:policy/assessments.json \
  | jq -cS '.trials[] | .sdk' >"$D/sdk.json"
echo "eaafe72ff54eca6f9be726e9ef308f1774b134fa1ce623493ba1dd6025c60704  $D/sdk.json" \
  | sha256sum --strict -c -
```

The controller record supplies the public SDK descriptor. Its digest must also agree with the [independently reviewed R8 inputs](../evidence/sdk-r8/README.md). The tag and the base qualification point to the same Git commit. Record the distinct repository revisions, guest identity, development host CLI, installed SDK CLI, controller, review tools and application hashes separately.

## Issue a new base qualification

Only the trusted repository operator may do this. Require prior static review of the unchanged subject and external controls. Capture the first successful qualification, its required check and its reviewed prerequisite before requesting a new check on the same commit. A fresh request changes which check is current. Do not retry an earlier Actions attempt, use a fork, issue a local self-approval or substitute the status of the controller branch.

Pull the current queue head and prepare a ticket with the actual inspection statement in `INSPECTION`. For reproduction, identify T14 and cite the first qualification digest in this statement. The workflow path filter needs a changed ticket relative to the queue head. Check the sole overlay, both parents, all input digests and the pending ticket digest outside the candidate before submitting it.

```bash
ref=refs/heads/ci/proven-acceptance
git fetch --no-tags origin "$ref"
previous=$(git rev-parse FETCH_HEAD)
test "$previous" = "$(git ls-remote origin "$ref" | cut -f1)"
python3 -IB toolchain/ci/ticket.py --previous "$previous" --baseline "$S" \
  --inspection "${INSPECTION:?supply the reviewed scope and findings}" >"$D/ticket.json"
C=$(jq -er --arg s "$S" 'select(.subject==$s and .purpose=="initial") | .control' "$D/ticket.json")
test "$(git rev-parse "$C^1")" = "$previous"
test "$(git rev-parse "$C^2")" = "$S"
test "$(git diff --name-only "$S" "$C")" = policy/authorized-snapshot.json
test "$(git diff --name-only "$previous" "$C" -- policy/authorized-snapshot.json)" = policy/authorized-snapshot.json
git show "$C:policy/authorized-snapshot.json" >"$D/approval.json"
echo "$(jq -er .ticketSha256 "$D/ticket.json")  $D/approval.json" | sha256sum --strict -c -
cat "$D/approval.json"
```

After reviewing that exact ticket, the authorized operator submits it by fast-forward and identifies the new run by the controller commit.

```bash
git push origin "$C:$ref"
gh run list --repo hculap/Proven --branch ci/proven-acceptance --commit "$C" \
  --json databaseId,headSha,workflowName,status,conclusion
```

Record the independent workflow ID as `RUN`, the evaluation job ID and the external check ID. The [workflow](https://github.com/hculap/Proven/blob/7dde37421827058d57ae24aa291c838d573a4dab/.github/workflows/qualification.yml) admits the immutable snapshot, opens the check, uses a clean hosted checkout, records all tracked digests, builds the real host, executes the PR profile and preserves both success and failure evidence. Check each outcome including publication of the required status. An evaluation failure cannot earn release credit.

## Authenticate a successful run

```bash
gh run watch "${RUN:?set the recorded Actions run ID}" --repo hculap/Proven --exit-status
python3 -IB toolchain/cycle/measurement.py qualification "$RUN" "$C" "$D/worker" \
  >"$D/measurement.json"
python3 -IB toolchain/ci/qualification.py --directory "$D/worker/review" \
  --measurement "$D/measurement.json" --sdk "$D/sdk.json" --controller "$C" \
  --out "$D/qualified"
Q="$D/qualified/prerequisites/qualification.json"
ID=$(jq -er --arg s "$S" 'select(.subject==$s and .status=="PASS" and .scope=="PR")|.runId' "$Q")
P="$D/worker/review/evidence/cli/work/project/out/$ID"
echo "$(jq -er .reportSha256 "$Q")  $P/report.json" | sha256sum --strict -c -
echo "$(jq -er .elf "$Q")  $P/bin/inventory" | sha256sum --strict -c -
jq -e '.run.status=="PASS" and .run.transport=="native" and (.operations|length)==4
  and (.checks.tests|length)==12 and all(.checks.tests[]; .status=="PASS")
  and (.checks.required|length)==10' "$P/report.json"
jq '.checks.mutations[]|[.id,.status,.propertyId,.goal,.witness,.reason]' "$P/report.json"
jq '.verified|map_values(.verification|del(.cases))' "$P/outside/T11/summary.json"
jq -r '.checks.checkerReceipt' "$P/report.json"
sha256sum "$P"/{inputs,ir,openapi,bindings,report}.json "$P/report.md" "$P/bin/inventory"
```

Inspect the strict checker record in the same directory as the referenced receipt, including its consumed status. Read T11 and T12 transcripts, actual verifier verdict and publication, action logs, measured socket list, restart, framing limits, invalid-input behavior and independent state history. Check the original [control classifications](../evidence/qualification-r6b/README.md). A timeout, malformed proof or syntax error cannot kill M-EXACT. Review [dependencies and assumptions](../ASSUMPTIONS.md), [license](../../LICENSE), [notices](../../NOTICE) and [distribution evidence](../evidence/sdk-r8/README.md).

## Replay the extension and compare

Use only the original signed SDK, frozen T13 policy and review, captured participant files, receipt and projection. Follow the [replay commands](replay.md) in another clean operator checkout. Complete the [extension checks](../../toolchain/trials/extension/README.md) on both publications. Require all five routes, four documented operations, V01–V11 and the unchanged original four-route example.

Use a separate clean checkout of the authenticated operator build at `b7d0697fab4effd6552ca9917ee98c455f1c3e6f` throughout audit and release. Authenticate its Git objects before use. The [procedure review](../reviews/reproduction-preflight.md) covers the earlier rehearsal. Use [four source descriptors](../../toolchain/adjudication/README.md#four-immutable-run-descriptors) and the independently built release operator. Its two comparisons require the complete input identity, IR, OpenAPI, generated artifacts, claims and decisions to agree within each pair. Require separate clean workspaces, run identities, receipts and artifact IDs. Record both ELF hashes and investigate every difference, including a changed guest image. Preserve rejected pairs. A new measurement cannot erase a previous mismatch. Rehydrate the [original reports and logs](../../toolchain/adjudication/README.md#rehydrate-the-original-report-with-every-log) and perform separate native and public release reviews.
