# Developer acceptance controls

These are supplemental AG05 observations. The signed developer timing
suites and the original CLI, MCP, CI and release controls keep separate
records. A completed transport receipt has no release authority.

Review the [guest](../../../tests/decision/development) and
[workflow](../../../.github/workflows/developer-faults.yml) before
creating an assignment. The signed release is installed once per fresh
GitHub worker. The guest has loopback only. Its temporary mount views
expose an absent or substituted checker to the real client. The
restoration check compares the original SDK inventory and authorization
files. The application cannot select the control, command or checker.
Do not run the privileged guest on a workstation.

Use an isolated clean checkout at the reviewed operator source. Fetch the
signed source and any previous queue head as Git objects. Keep the
[separately authenticated descriptor](../../../docs/evidence/sdk-r9/descriptor.json)
and ticket outside the checkout. The following commands create a local
commit without dispatching a workflow.

```bash
set -euo pipefail
umask 077
ctl=toolchain/developer/faults
python3 -IBS "$ctl/test_controls.py"
python3 -IBS tests/decision/development/test_offline.py
previous=()
ref=refs/heads/ci/proven-developer-faults
if test -n "$(git ls-remote origin "$ref")"
then
  git fetch --no-tags origin "$ref"
  previous=(--previous "$(git rev-parse FETCH_HEAD)")
fi
python3 -IBS "$ctl/control.py" --source "$SOURCE" "${previous[@]}" \
  --descriptor "$DESCRIPTOR" --sha256 "$SDK_SHA256" --out "$D/ticket.json"
```

Independently compare the controller parent list, workflow hash, request
and ticket digests, the SDK and the observer files. Require the exact
single addition of `toolchain/developer/faults/request.json` and an
unchanged remote previous head. Only the reviewed operator issues the
selected commit with `git push origin "$CONTROL:$ref"`.

After completion, use the same clean reviewer checkout and the trusted
queue and signed source objects. Run once per job with its actual numeric
ID and corresponding suite (`dev`, `background` or `strict`).
The output must be a fresh absolute path.

```bash
python3 -IBS "$ctl/observe.py" \
  --source "$SOURCE" --control "$CONTROL" --run "$RUN" --job "$JOB" \
  --lane "$SUITE" --workflow-sha256 "$WORKFLOW_SHA256" \
  --request-sha256 "$REQUEST_SHA256" --sdk-sha256 "$SDK_SHA256" \
  --out "$D/$RUN/$SUITE"
```

Compare both GitHub snapshots, the three authenticated receipts, the
independent command observations, closed requests, publication state
and executable identities. The local reader uses the reviewed source
for its replay. It never runs archived programs or imports archived
code. Keep failures even when only partial observations are available.
A missing job or a guest failure cannot count as a checker refusal.

On failure the sealer also checks any terminal directories left behind
before the journal was flushed. Its separate `evidence/failed-terminal`
tree accepts direct, fully hashed closed requests with an empty private
work directory. The work directory, reservations, pending challenges
and live worker files never enter that output. A failed sweep propagates
its exit status while preserving the original measurements.
