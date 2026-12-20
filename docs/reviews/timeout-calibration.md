# In-flight timeout measurement

The [R5 protected job](https://github.com/hculap/Proven/actions/runs/50608239894/job/156158514884) failed the in-flight launch check. Its timeout slot recorded two authorization calls and no Bazel launch. The preserved process trace hashes to `9386beb57946f2ce04fc31688d8469e95e307fc25b0f7e3d39aead06dab9d927`. On that host half the shorter successful proof rounded down was 59 seconds. The timeout pilot wrote build/request.json about 69.205 seconds after the base marker. The returned 6 alone cannot establish T11.

The harness now pins the request and engine at each positive proof and checks them in the archived pilot. It checks linked run, target, status, ELF, inputs, source, ordered invocations and clock bounds. It uses the whole second nearest the midpoint of the overlap of both successful publication launch intervals, measured from the recorded start of each prove command. Missing support or no interior second fails the qualification. The calibration is recorded in `cli/timeout-calibration.json`. One fresh negative pilot must still cross the actual tool boundary, record timeout status 124 with matching metrics and satisfy both exit-6 checks and the protected decision tests. No retry, default time, synthetic failure or new exception is admitted. Product timeout semantics, tests/cli expectations, build and proof inputs are unchanged.

Codex interfaces prepared patch `5331f1d6c8c9ad8e1331cb9b249c52fd1afc6dc0a892cd0a0012b7d2b821eee3` against 33b8dca. Separate technical review by codex toolchain_review covered four historical replays and 159 adverse probes including mixed, reordered and changed records (review-3.log `9a9e214786f3cd27234ed55426e7f1d22998818da6e0f1f0cac2a4f221d009cb`). The historical R5 sample would select 100 seconds. This is diagnostic information only. No credit attaches to a historical refusal.

Local reproduction uses an expanded authenticated [M3 archive](https://github.com/hculap/Proven/actions/runs/50563656222) including the spawns.json stream. The compact replay alone omits that stream. A read-only MCP case also lacks the required successful publication. Both insufficient inputs were rejected. With the full input, all 17 tests passed (observer-m3.log `955eedf3d58a769b4ff554f97252567aca4de6cd4d967163b37b50e8d8a9f0d2`).

```sh
python3 -IB toolchain/cli/acceptance/test_offline.py -v \
  --link "$archive/evidence/m3/link" \
  --generated "$archive/evidence/m3/T02/identical/1/output"
```
