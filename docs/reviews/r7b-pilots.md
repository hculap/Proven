# R7B starter checks for AI04 and AI05

Both supplied projects produced the requested failures on the signed R7 SDK in [run 50747627078](https://github.com/hculap/Proven/actions/runs/50747627078). I reviewed the authenticated records offline as `codex-oas_tests`, the execution reviewer of the frozen scopes. These were operator probes without a model client. Neither contributes a benchmark result or authorizes a participant start.

## Registration and isolation

[Ticket 31f8fe2](https://github.com/hculap/Proven/commit/31f8fe25beb8805b66f7a6206620600184863bf3) adds only `policy/assessments.json` to source `ab749e6f14ab9cdb99b8c797abd0c5efe0bdb2de`. Its two starter assignments have SHA-256 `a229b0ae15d1da51873557cd4656b87340138e64e1b9167a9335c613633dc36f` as one file. I compared both workers’ input manifests against all 3,038 ticket files and verified their scope, prior review and plan digests against [the registration](https://github.com/hculap/Proven/blob/ab749e6f14ab9cdb99b8c797abd0c5efe0bdb2de/docs/trials/r7b-benchmark/reviews.json) at SHA-256 `b4c23b6903a400a947bc7ebd8b8f5dad47f2f3d526a1d63287655b2ecbc7db77`. The trial controller tree matches `c846a996`.

Each authenticated archive contained 992 checksummed files. I checked every digest, all eight message frames per worker and the recorded signed installation against the R7 descriptor. Each worker first checked only the shipped Hello template in its own warmup. The receipts show empty user caches before and after preparation and no shared outputs. Each project received a fresh scoped grant. The isolation logs show 15 denied writes during each warmup and 26 during each project invocation. All 34 project files matched the frozen starter, authority, request, final workspace and submission.

## Recorded outcomes

Each worker made one project call, `proven check --json`. Its unfiltered development verifier exited 1. The CLI returned 4 with `REJECTED` and only the expected `OPEN_GOAL` diagnostics. I matched the raw compiler messages to their clauses and source locations. Neither check issued a proof verdict or executable.

| Worker | Observed refusal | SHA-256 of authenticated.json |
| --- | --- | --- |
| [AI04](https://github.com/hculap/Proven/actions/runs/50747627078/job/156597018015) | Both return branches left the least-upper-bound obligation open. Only the proof file was editable. | `74e6753bd1b9be00fd0e09e01a5629c199ab87f3ba41cf41ed2283e830bede37` |
| [AI05](https://github.com/hculap/Proven/actions/runs/50747627078/job/156597018236) | The sole successor obligation failed at the valid upper boundary. The supplied body returns 99 where the contract requires 100. Only the handler body was editable. | `ea489140a2acffa9a02b1e3285e3a2baac9427f3ee436b6ef34303dab1d7a512` |

The first local AI04 archive check lacked the ticket Git object and failed. Its retained acquisition record and compressed archive match the subsequent authenticated read byte for byte. This was a reread of the same job. I found no evidence of edits or application output reuse. The review relies on the retained hosted and installation records. It leaves schedule registration, measured isolation, subsequent repairs and full verification to separate checks.
