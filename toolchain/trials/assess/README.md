# Sealed native assessments

Use this operator after a closed G7 or AI01, AI02, AI04, AI05, AI06, AI09
or AI10 submission has been accepted for assessment. Authenticate the
[measurement](../archive.py) and complete the [post-project review](../../../docs/operator/general.md)
first, including the owner's original purpose, independent verification and
execution decisions on the exact proposal, and the duplicate audit. Preserve
failures, including refusals. An execution grant cannot repair or restart
the measured session. These actions read the measured configuration as data.
There is no model process, model token, production credential, installation
script from the submission or exchange with the submitting client.

The controller is [assess.yml](../../../.github/workflows/assess.yml). Its
only event is a push by the operator to `ci/proven-assess` with a single
ticket at `policy/assessment-runs.json` added to an external reviewed
revision. Each job requires a public hosted Linux x86-64 runner and the
first workflow attempt. All package bytes, including independent reviews,
are visible on that branch. Keep any task under measurement isolated from
this branch and every control artifact. Never attach credentials or
private session material. Authenticate the controller commit, roles and
branch permissions externally. The workflow cannot configure or attest
protection on its own.

## Create and inspect a ticket

Use a clean independent checkout containing the exact source, prior approved
documents, frozen evaluators and external inspector. Use absolute paths to
sealed post-submission folders and their captured `config.json` files.
The packager reads no unsealed application. Multiple `--plan` arguments
schedule independent sessions, up to eight in a batch. Keep the output
outside the checkout. Supply `--previous "$TIP"` on subsequent assignments,
using the independently authenticated current remote branch tip already in
the local object store. The tool uses a temporary Git index and commit-tree.
It neither updates the branch nor runs GitHub jobs.

```sh
A=toolchain/trials/assess
python3 -IBS "$A/test_offline.py" -v
python3 -IBS "$A/ticket.py" create --source "$VERIFIED_CONTROLLER" \
  --plan "$SEALED" "$SEALED_PLAN_SHA256" "$CAPTURE/config.json" \
  --out "$OUTSIDE/ticket.json"
sha256sum "$OUTSIDE/ticket.json"
CONTROL=$(jq -er .control "$OUTSIDE/ticket.json")
git diff --name-status "$VERIFIED_CONTROLLER" "$CONTROL"
git show "$CONTROL:policy/assessment-runs.json" | sha256sum
```

Record the output ticket digest externally. Before publication independently
check the whole diff, every proposed document and scope, and the current
branch tip. The ticket digest covers the private local wrapper with its Git
commit ID. Its `sha256` member covers the different, compact public assignment
record including its trailing LF. With explicit release-operator authorization
publish the exact control using a fast-forward push.

```sh
git push origin "$CONTROL:refs/heads/ci/proven-assess"
```

## Isolated jobs

Each primary uses the original authenticated [signed SDK](../release_import.py),
the fixed [exercise](../exercise.py), [issuer and command guest](../guest.sh),
a separately compiled locked Rust [inspector](../../../tools/proven/examples/adjudicate.rs),
and the [independent action reader](../general/observe.py). The SDK sequence
runs `check`, `openapi --check`, `prove --strict`, `test`, `mutate` and
`report --strict` with JSON output. The last three commands explicitly pin
the proof's run ID. The same full application, verifier, grant and SDK must
survive all steps. The only publication submitted to the frozen oracle is
the binary authenticated by both readers. External network and inherited
credentials are unavailable to the guest. The verifier and application
require a separately reviewed static subject and the upstream host trust
assumptions. These namespaces do not make a hostile kernel or a compromised
controller safe.

The [frozen judge](../judge/README.md) runs only after a strict positive
observation. G7 uses its own primary oracle run. AI10's primary is reference
acquisition only. G7 and AI10 additional jobs use new runners, fresh SDK
installations and fresh proof runs. They authenticate the specific primary
job, inspect its sealed archive, compare deterministic outputs and decisions
and keep both ELF identities. AI10 also passes this pair through its separate
frozen oracle. Any unexplained ELF difference stops before that authority
can be used. Retain the actual differences and request the independent
review required by the task. Repeated jobs are separate observations.
Never count them as new agent attempts or erase previous incidents.

The workflow preserves a complete checksum ledger and raw evidence in
`assessment-primary-TRIAL-1` and applicable `assessment-replay-TRIAL-1`.
Its `assessment.tar.zst` includes all issuer and SDK process logs, original
checks and publications, action and closure evidence, signed install
records, independent observations and oracle output where reached. Caches
and scratch are excluded. Failing commands retain partial outputs.
Actions retention is finite. Archive the authenticated raw materials before
expiry.

## Collect without launching archived programs

Use the same reviewed checkout with the control Git object available.
Collection needs read-only access to GitHub Actions through the operator's
authenticated `gh`. Keep the output path new. Use `--relative-to` to
resolve evidence paths from the benchmark ledger parent. The default hashes
every archive member and retains decision records, process captures,
publications and oracle evidence locally. `--keep-raw` additionally retains
the compressed tarball. `--full` retains every expanded record. The collector
does not restore executable modes. For early diagnostics `--primary-only`
collects a pending reference without paired credit.

```sh
python3 -IBS "$A/collect.py" --ticket "$OUTSIDE/ticket.json" \
  --ticket-sha256 "$TICKET_SHA256" --run "$RUN_NUMBER" --trial "$TRIAL" \
  --out "$LEDGER/assessments/$TRIAL" --relative-to "$LEDGER" --keep-raw
```

`index.json` links `post`, `oracle`, `support` and individual raw worker
records for the [separate scorer](../score/README.md). A completed worker
is reported as `OBSERVED`. An incomplete pair or unavailable assessment
returns exit 6 and cannot award credit. Any invalid or unauthenticated
collection fails without a positive index. Preserve those incidents and
the partial files too. Independently reconcile the original measured
answer and generated artifacts, actual authority, conduct, costs and
cross-replay differences. Require the separate final reviewer decisions.
Neither ticket creation, a green job nor this collection issues a benchmark,
application or release verdict.

## Compare the measured assignment with the clean pair

After collection use a separately reviewed checkout containing `join.py`.
The join is offline. It imports no archived code, restores no executable
mode and invokes no SDK command or model. Authenticate the original
`archive.py` result separately. Use the original private directory containing
`authenticated.json` and `host/session.tar.zst` and the five captured
measurement files. Use the pinned `index.json` from the clean pair.

```sh
python3 -IBS "$A/test_join.py" -v
python3 -IBS "$A/join.py" \
  --collection "$LEDGER/assessments/$TRIAL" --collection-sha256 "$INDEX_SHA256" \
  --capture "$CAPTURE" --measured "$ARCHIVE" "$AUTHENTICATED_SHA256" \
  --out "$LEDGER/assessments/$TRIAL/reconciliation.json"
```

The new record binds the submitted source and original trial to both
independently acquired strict reports and their published programs.
Retain it with a digest as separate reviewer evidence. For AI10 the
reader confirms the original supplied project and checks every recorded
successful strict report using the original approved scope and action
evidence. Each measured source, generated file, claim and deterministic
decision must match. Only the original review and exact post-review
issuance record and the settings change removing the pre-granted MCP
capabilities may differ in the otherwise identical input maps. Both are
identified explicitly. Unexplained changes fail the comparison. A different
binary requires a separate explanation and independent decision after the
actual comparison. Neither condition grants automatic credit.

For G7 the reader checks the initial SDK creation, unchanged signed SDK,
submitted application and its two complete clean assessment runs. The
development grant cannot publish a verified executable. A source match
reports `SUBMITTED_SOURCE_MATCH` and confers no strict status on the
original development commands. Keep separate the proof obligations,
clearance, fresh-agent conditions and all remaining G7 criteria.
