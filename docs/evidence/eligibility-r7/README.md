# R7 extension attempt

**T13 failed.** The one [registered session](../../trials/r7-eligibility/session.json) reached submission on the [reviewed SDK](../sdk-r7/README.md). [The worker](https://github.com/hculap/Proven/actions/runs/50754295123/job/156618201114) succeeded in retaining the attempt. The framework blocked the extension before its proof or tests could run. V11 remains unverified. There was no second client, intervention or source repair. There is no qualifying T14 extension replay.

The [session record](session.json) binds the approved assignment, client, input and response digests, diagnostics, timings and terminal state to the original evidence. It records 349.216728747 active seconds, 275.431815475 seconds in queue and installation, two check/prove invocations and nine mediated requests. The [scope](../../trials/r7-eligibility/README.md) allowed up to 7,200 active seconds, 30 such invocations and 400 requests. The freeze at 50742468566 generated only a policy proposal.

| Observation | Result |
| --- | --- |
| `describe` and both `explain` calls | Exit 0. The second explanation displayed the policy refusal. |
| `check`, `prove --strict` and `openapi` | Each returned 3 with `BINDING_RESULT` on the generated render arm. |
| `test` and `mutate` | Each returned 3 with the same error and `MISSING_PROOF`. |
| `report --strict` | Exit 3 with the original binding error. No acceptance. |

The decisive comparison is independent of the handler body. In the [flat generator](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/generation/server.rs#L255-L269), the result arm retains two input positions for a path parameter and a query parameter. The [R7 audit](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/action/binding/server.rs#L146-L160) reconstructed a single position. Its exact layout check correctly refused unequal token sequences. This is a framework defect. No conclusion about the submitted code's correctness follows.

## Record custody

The authenticated archive index SHA-256 is `1a65d0e97541fc9f976d3f20ab0c02bd795d521552ffe2375335fb659810d140`. Its 2,098 file entries and the original submission, six-file diff, events, command and receipt bytes are retained under `out/input/study/extension-r7/session/{archive,submission}`. The [session record](session.json) gives their individual identities and the compressed archive hash. The raw participant code and proposed proof stay outside all future participants' materials. No observer may use a later framework change to award credit to this attempt.

## Independent checks

The [execution review](execution/REVIEW.md) reconciles the command receipts,
meter and terminal status with the [capture index](execution/execution.json).
The [binding diagnosis](binding/REVIEW.md) identifies a second incompatibility
between PR and standalone test identifiers. It distinguishes that static
finding from the observed renderer refusal and gives the
[inputs to both comparisons](binding/pins.json). Neither finding reopens the attempt.
