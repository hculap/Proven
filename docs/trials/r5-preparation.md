# R5 study preparation

The [experiment rules](experiment.md) and [G8 requirements](../POC-AGENT-SCOPE.md)
apply. The [preparation policy](../../toolchain/trials/preparation.json)
has SHA-256 `d582f365aaee402c544cc53f4b736e9445ab5b7e3f0271fd144d120a5ec5097e`.
Every newly scheduled benchmark cell, including the written tasks and
every arm, uses the same policy. Voting uses it independently. The signed
starter calibration and the signed starter exercises also use it.

## What is cold

Each worker starts on a newly assigned GitHub-hosted machine. The operator
authenticates and installs the pinned SDK as before. The application has a
fresh workspace, user home, user cache and temporary directory. No previous
application, build result, proof, model state or writable cache crosses a
worker boundary. The signed SDK retains its fixed read-only toolchain and
library material. Independent post-submission assessment, clean replay and
SDK installation timing stay outside this preparation procedure.

## What is warmed

Before the worker sends the ready signal, it runs one `proven check --json`
against the signed Hello template. This is operator work and receives no
application credit. The [host preparation](../../toolchain/trials/warm.py)
uses its own offline guest and workspace under `preparation/`. It verifies
the template against the signed starter digest. The first target is
`//app:hello.dev`. A separate invocation must then succeed on
`//app:hello.tests.dev`. A filter, diagnostic, timeout, missing attempt,
reused invocation or failed command stops the worker. The preflight call
has its own 1,200-second limit.

The host can retain operating-system file pages for shared read-only SDK
files. No output is copied into the measured application. The operator
checks the application's home, temporary directory and cache before and
after preparation. Neither the model nor the measured guest receives the
preparation workspace. Arm-specific skills and MCP permissions do not
affect the operator's call.

Preparation consumes machine time and may add disk, memory and I/O
pressure before the measurement. Record its own start and end separately.
The client queue and installation interval covers only the wait between
opening the connection and receiving the ready signal. These intervals
can overlap. Preparation does not extend any active budget. Use the independent
[host counters](../../toolchain/trials/TELEMETRY.md) to investigate
resource loss. No resource quota, client, model, SDK command or network
policy changes as part of this procedure.

## Freeze, refusal and evidence

Use the [normal freeze and launch procedure](experiment.md#execution)
from a clean, independently reviewed controller commit containing the
marker. Regenerate the schedule and tickets for the new controller.
The [scheduler](../../toolchain/trials/campaign.py) binds the marker to
the cache identity alongside the signed SDK, new host and empty user
cache. Each cell has `warmup=true` and the same `preparationSha256`. The
entire schedule is checked before issuing each slice. Preserve the seed,
controller, SDK, reviews, schedule hash and original ticket identities.

The [worker](../../toolchain/trials/worker.py) checks the tracked marker
and assignment before the exchange. Preparation must finish before the
ready record, the active-clock handshake and model startup. A failed
preparation or lost worker before measurement is unavailable. Preserve
the original job, diagnostics and incident record. Never replace that
cell, change the budget or omit it from the denominator.

In the checksummed worker archive, inspect `evidence/warmup/receipt.json`,
`calls/1/` and `link/dev/{0,1}/` below the same warm-up directory. The
[archive reader](../../toolchain/trials/archive.py) checks the original
SDK manifest, template, exact call, isolation, two commands, metrics, exits,
logs and attempt identities. The [independent reader](../../toolchain/trials/score/preparation.py)
reconstructs the expected `proven.warmup.v2` receipt and record roster.
The benchmark scorer also binds the controller marker and cache hash
and checks that the preparation run is unique. This evidence never counts
as an application proof, application test or benchmark success.

Historical R1–R4 controllers without the marker retain their original
archive format. The existing T13 measurement still requires both Hello
targets under its separate protocol. T13 baseline freezing and model-free
replay do not invoke preparation.

Run the inert controls from the repository root.

```sh
python3 -IBS toolchain/trials/test_preparation.py -v
python3 -IBS toolchain/trials/test_campaign.py -v
python3 -IBS toolchain/trials/score/test_offline.py -v
```
