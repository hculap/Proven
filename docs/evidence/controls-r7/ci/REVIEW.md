# R7 AG05 protected CI cross-check

**The original PR passed and the isolated checker substitution failed.** The [stored controls](review.json), [qualification](../../qualification-r7/README.md) and [external observations](../external.json) agree with the retained records and read-only GitHub responses. [Pins and scope](pins.json) identify the versions reviewed. I contributed to the checker and CI observer. I performed this separate evidence check without issuing a status, owner approval or release decision.

## Historical status

| Original run | Required check | Finding |
|---|---|---|
| [50646508453](https://github.com/hculap/Proven/actions/runs/50646508453) | [156278313051](https://github.com/hculap/Proven/runs/156278313051) | All four jobs passed on subject `7401ad6`. The [PR record](../../qualification-r7/verified.json) matches the [original controller and report](original.json). |
| [50646620245](https://github.com/hculap/Proven/actions/runs/50646620245) | [156278638621](https://github.com/hculap/Proven/runs/156278638621) | Subject `95edb2a` changed only `programSha256` in the checker lock to the R4 CLI digest. Admission and begin passed. Evaluation rejected the wrong verdict before the candidate job step. Its preservation step also failed. Finish published failure. Both job logs matched their pins and all eight recorded lines. |

On 21 December 2026 between 06:56 and 07:03 UTC, GitHub returned both original results by ID. The latest status for the positive subject was already [a separate check](https://github.com/hculap/Proven/runs/156582273836) in progress. The original live collector requires its own current check. The [historical reader](../../../../tests/decision/historical.py) matched the original IDs and rejected substitution of this newer ID. These results establish no current authorization.

All four [ruleset](../external.json) responses, nine listed effective branches and workflow defaults matched. Rule 30019232 strictly requires `Proven / reviewed-acceptance` from app 15368 on main with no listed bypass. The acceptance and observer commits were on the protected queue histories. The separate installed-controls branch returned no effective rules. Queue protection still trusts the maintainers who can append work.

## Evidence and limits

I streamed the [original archives](original.json) and matched all 5,633 positive and six negative file digests. The positive inventory contained 17 authorizations, ten proofs and one strict result. Their requests, responses, challenges, receipt hashes and final records agreed. The PR used a source-built CLI. Its [installed SDK reference](../../qualification-r7/verified.json) names a different binary. The [PR report evidence](../../qualification-r7/linked.json) supports T01–T12 and V01–V10. HTTP content remains tested. Only M-EXACT earned a semantic kill. Both [standalone failures](../../qualification-r7/supplemental.md) remain failures.

[Observer 50741840784](https://github.com/hculap/Proven/actions/runs/50741840784) at `25690d7` matched the [ZIP and archive](authenticated.json), 71 member digests, 67 indexed observations and the production readers. I reconstructed all 62 changed file entries across the [61 controls](controls/), including the six transformations requiring original file contents. Each refusal had matching positive observations immediately before and after it. All 183 observation IDs were distinct. The 3,132-entry inventory and the positive result were restored byte for byte.

Of the controls, 32 exercised ledger integrity, 16 called the strict reader directly and 13 covered the checker, admission, anchor, authority, command and report boundaries. [Publisher tests](publisher.json) intercepted five failure payloads and four pre-write refusals. The downstream reader rejected three digest substitutions. The observer had read-only permissions and ran neither application nor checker. Its simulated publisher calls carry no independent publication credit.

This review covers tested integration of the protected PR consumer. Separate evidence is required for the formal AIV claims, other consumers, the independent trials and full release. The [view check](../../qualification-r7/views.json) records the SI fields absent from the PR report and grants no release credit.
