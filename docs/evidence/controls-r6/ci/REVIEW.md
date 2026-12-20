# R6 AG05 consumer cross-check

**The published CI evidence matches the protected PR decision.** I found no discrepancy in the claims of the [controls](https://github.com/hculap/Proven/tree/c326bc0/docs/evidence/controls-r6) and [qualification](https://github.com/hculap/Proven/tree/c326bc0/docs/evidence/qualification-r6b) summaries within this review. [Pins and counts](pins.json) identify the exact inputs. I contributed checker and observer code. This is a separate artifact and API cross-check, without owner approval or a release decision.

## Live status and trust

On 20 December 2026 at 13:58–14:01 UTC, read-only GitHub requests matched the four ruleset digests, eight effective branch responses and default workflow permissions in `external.json`. Rule 30019232 strictly requires `Proven / reviewed-acceptance` from app 15368 on main with no recorded bypass. Rule 30047488 blocks force updates and deletion on the seven named queues. The latter became active after both PR jobs. The named controller commits are ancestors of their recorded queues. Queue protection gives no retrospective guarantee, no defense against a trusted maintainer appending new work and no proof of workflow honesty.

| Protected run | Required check | Finding |
|---|---|---|
| [50617985259](https://github.com/hculap/Proven/actions/runs/50617985259) | 156189046204 | Success on `33b8dca`. All four jobs passed. The published check, qualification, report, ELF and artifact match the prior B15 review. |
| [50618063045](https://github.com/hculap/Proven/actions/runs/50618063045) | 156189313970 | Failure on `b204bd7`. The only subject change was `programSha256` in the checker lock. Admission and begin passed. Evaluation rejected the wrong verdict before running the PR profile. Preservation also failed. Finish recorded failure. |

Both checks were current for their subjects. The negative evaluate and finish logs matched their recorded hashes and all eight landmarks. The earlier failed PR attempt 50614553733 remains failed. The earlier failed observations 50632280595 and 50632796567 concerned access to the same negative evaluation log. The first showed the client escape-sequence refusal. The second still called the endpoint without the flag. The final observer retries only that explicit refusal and keeps raw bytes in a private pipe.

## Observer and consumer coverage

[50632959572](https://github.com/hculap/Proven/actions/runs/50632959572) used `3c98bef`. Its GitHub ZIP digest, enclosed archive, 71 file hashes, 67 review observations, unmodified production readers and public acquisition matched. The positive qualification is the same PR record. Its 28 recorded decisions cover 17 grants, ten proof checks and one strict result. Both the initial file ledger and the initial positive response returned byte for byte.

All 61 interventions have a positive observation on each side and a specific matching refusal. The observer log agrees with 183 distinct observation IDs. The 32 ledger denials show provenance enforcement. Sixteen direct `records.strict` denials separately exercise the later reader. The remaining 13 concern the checker pair, admission, anchor, authority, command and report. Of 62 changed file entries, I independently reconstructed 56 replacements or absences. For the other six I checked the original digest, distinct changed digest, source transformation and failure evidence. Their full preimages were outside the small observer record.

The publisher checks intercepted five failure payloads and four pre-write refusals. The downstream check validator rejected three swapped digests. The observer had read permissions, issued no status and launched neither checker nor application. Only the two original hosted checks show real publication.

## CLI and MCP

The named selection matched all 12 prepared group digests, jobs, ZIP identities and coverage. The 261 product file modes and digests agreed at both worker revisions, `33b8dca`, `e622f4c` and `c326bc0`. The selected records contain 368 distinct calls and 891 consumed actions. Exit counts were 221 successes, six expected open goals, 62 checker absence or substitution refusals and 79 lost decisions. This comparison used the selected records and small acquisition metadata. I did not download the large archives or repeat the reader mutation suite. The 308 changes follow from the two test loops in `tests/decision/reacquire_checks.py`.

These CLI and MCP calls used the source-built host. The separately hosted installed job 50619066562 succeeded. Its runtime semantics are outside this review. AG05 still requires separate evidence from the actual stage 5 native and stage 6 public release consumers, including positive and negative outcomes. Neither the protected PR status nor this replay establishes a trial, clean reproduction or final gate.
