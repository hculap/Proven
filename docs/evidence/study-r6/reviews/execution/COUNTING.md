# R6 execution review and counting method

I reviewed all 30 first assignments in the frozen benchmark at controller `7acba27e85293a798b12a393cac711c4a8069ef1`. I used the AG06 criteria in `docs/POC-AGENT-SCOPE.md`, the adopted intent and technical qualifications, `docs/trials/experiment.md`, the signed preparation policy and the published R4 counting convention. R2 and R4 are distinct SDK cohorts. Voting, T13 and release decisions have separate evidence.

## What the counts mean

* **Invalid implementations** count distinct authored project snapshots that a specific diagnostic identifies as invalid. This includes specification, test and proof inputs. Repeated messages, local command errors, unsubmitted edits, controlled probes and supplied defects add no authored snapshots. A development rejection with exit 6 counts here only if the physical native log and specific source substantiate the error. That exit conveys no proof verdict.
* **Detected violations** count each such diagnosed snapshot, each separately observed supplied defect, and each required AI08 denial at its intended layer. AI04 starts with two open goals in one snapshot. AI05 starts with one defect. Operator mutations, preliminary MCP discovery refusals and duplicate displays add none.
* **False acceptances** count approval of invalid input at a layer with decision authority. A successful read, diagnostic check, draft report or transport exit cannot grant acceptance. Zero means no instance found in the records examined. It makes no claim about unseen behavior.
* **Interventions** use the recorded controller counter, isolated invocation, transcript and the operator declaration. The operator `codex-coordinator` confirmed no coaching, changes to participants, model handoffs, human interventions or repeated measured starts. I checked for contrary observations. A later model-free assessment cannot replace the original activity. Missing counts would remain UNKNOWN.

Across the per-cell records I found five distinct rejected authored snapshots, six separately detected supplied defects and thirteen controlled policy or tool denials. That yields 24 detections. Five intermediate checks returned UNKNOWN_DIAGNOSTIC. I traced each to the exact native log, changed input and subsequent command. I observed no false acceptance or human intervention. These are execution findings. A separate reviewer determines the technical outcome.

## Conditions and limits

The fixed schedule selects one fresh GitHub-hosted x64 job on Ubuntu 24.04 per cell, the same signed SDK, the same client and high-effort model identifier, and 9,000 active seconds, 40 combined verification attempts and 250 SDK requests. The assigned assistance differs by arm. A receives CLI and documentation, B also receives the pinned skills, and C also has the MCP channel. The controller restores hidden skills outside arm A's view. Every measured job had empty user caches at preparation, separate signed Hello preparation before readiness, and two individually observed, unfiltered Hello compiler targets. No application output was transferred from preparation. The operating system may cache read-only SDK pages.

I treated matched hardware as the preregistered hosted tier and resource class. The outer worker telemetry under `evidence/host-fetch.jsonl` and `evidence/host-run.jsonl` showed four visible CPUs and the same CPU quota class. The following aggregate provider classes use the public definitions in `toolchain/trials/TELEMETRY.md`.

| Class | A | B | C | Total |
| --- | ---: | ---: | ---: | ---: |
| 1 | 6 | 6 | 7 | 19 |
| 2 | 4 | 4 | 3 | 11 |

The provider mix and visible memory varied. The records show no corresponding change to permissions, cache policy or limits. Provider variation, concurrent scheduling and the cold installation interval can affect timing. No timing advantage, physical host equality, subscription price per call or backend revision beyond the configured model can be inferred.

## Evidence checked

I rebuilt the scheduled packs, permission profiles, contiguous ticket overlays, assignments and all 30 subject digests from the original records. I checked that the 489 client tool starts had matching completions, with client usage and failure records retained separately from the 188 metered requests and 50 combined attempts. The original jobs had 30 distinct preparation run IDs and 60 distinct Hello invocation IDs. I streamed all 30 original compressed archives as inert data, matching 58,325 file hashes to the authenticated inventories and checking 556 chained frames against the local operator copies.

The measured workers recorded 169 SDK client executions, 151 external preparation requests for grants and 53 distinct granted snapshots summed within sessions. Nine AI08 protected changes were refused before an SDK client could launch. The ten initial missing-session refusals in C have no recorded method and no remote execution. I checked 4,037 measured read-only path probes, separately from the 450 Hello probes. These records cover the designed launch boundary and rely on the trusted operator, hosted runner and sandbox.

I linked each later assessment to the untouched submission. The 21 native assessments include 24 compact worker records when the three AI10 reference jobs are counted. I matched every retained file to the authenticated inventories, covering 15,717 retained entries out of 45,195 listed entries, excluding the inventory files themselves. For omitted bytes I rely on the collector's authenticated archive and inventory digests. I checked the grants, process evidence, published executables and consumed strict decisions, and the 1,275 logged HTTP exchanges. HTTP observations are empirical. The nine written jobs were checked against their worker ZIPs, sealed input and original answer digests, reviewer records, data-only process arguments and interpreter identities.

I am `codex-oas_tests`, the execution reviewer for these records and the earlier linked scope or conduct checks. I evaluated the recorded authority, work and observed controls independently. This review runs no participant code or archived evaluator and grants no scope, technical grade or release authority. It uses authenticated receipts and operator attribution. It provides neither a cryptographic signature on a person nor kernel-wide tracing.

## Trusted inputs

All file references in the individual receipts are relative to the original record root through the per-cell subject. Digests below cover the complete files.

| Input | SHA-256 |
| --- | --- |
| `series-r6/benchmark/schedule.json` | `01230c377736cd95c261f2b845a87d92aac6b06c7556555188908c73b3ec4217` |
| `r6-ledger.json` | `a0ddea359c0f01981d386bf5ace972826e4e7fa0bc90d537519f6677cda0afc9` |
| `r6-inspection/subjects.json` | `d64b77a91b0f55261c5ace12dc2f2d2084240e4133caa4d778583ad9f46efd66` |
| SDK descriptor referenced by every assigned configuration | `bec7a14dc8d19f7fe4cfa6bf828f09645b772df2ceab6edbb9848cd0c34ebdeb` |
