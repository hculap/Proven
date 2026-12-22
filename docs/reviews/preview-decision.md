# Unverified preview in daily work

On 22 December 2026 at 06:36 UTC the owner was asked whether to change the PoC requirements to the following table and start building a preview without proof in `proven dev`. The table was in Polish. This is a translation.

| Stage | Limit then | Proposal |
|---|---|---|
| Preview after a save | 3 s with a full proof | 3 s without a proof, labelled "unverified" |
| Errors from `proven check` | 5 s | unchanged |
| Full proof | 10 s | 30 s, in the background |
| Release | only with a full proof | unchanged |

The same message said that a preview guarantees nothing and also shows code that the proof may reject a moment later, that the measured 0.3 s covered neither the generator nor `proven dev`, that the first build of a session took 24 s, and that the whole preview still had to be built and measured.

At 07:34 UTC the owner answered "zmien prd robmy jakxrstl na codzien bez dowodu ma buc jake tabeli!". In English, change the PRD, let us work as Rattle does, day to day without a proof, as in the table. The same message handed the remaining work from Codex to Claude.

The [preview scope](../POC-PREVIEW-SCOPE.md) with its [input digest](../preview-inputs.sha256) applies this decision. It follows the earlier additions in leaving the bytes of the PRD and of the [iteration scope](../POC-ITERATION-SCOPE.md) unchanged, because signed evidence, review baselines and frozen trial material refer to their digests.

Two readings are the coordinator's and not the owner's. The table names no separate limit for business logic, so LAT02 keeps its 10 seconds. The proof limit is applied to `proven prove --strict`, `proven build --strict`, `proven prove --background` and to the proof that `proven dev` runs behind the preview.

The question which edits a preview may run was sent to the owner on 22 December 2026 and is open. An independent verification review of the changed scope is pending. This record approves no signed release, trial, proof rule, compiler change or exception.
