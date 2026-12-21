# R7 Inventory qualification

[Job 156278325279](https://github.com/hculap/Proven/actions/runs/50646508453/job/156278325279) accepted the four-route Inventory application at [7401ad6](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb). This decision applies to the PR scope. The controller used a separate commit and a reviewed admission. The [status check](../../trials/r7-eligibility/prerequisites/check.json) and [external rules](rules.json) were authenticated before issuing a second clean checkout. Release acceptance additionally requires T13 and T14.

| Identity | Value |
| --- | --- |
| [Strict decision](../../trials/r7-eligibility/prerequisites/qualification.json) | `p-a1e94487b725b703d82ce729d42fcbb6` |
| [Source and B16 prerequisites](../../trials/r7-eligibility/prerequisites/subject.json) | `c333568e77e40967a4f0e88abaacc5c54b7121eb89204f6bf60a209898acb60a` |
| [Controller](../../trials/r7-eligibility/prerequisites/ticket.json) | `8fecf7413ad33ff0c6328e4497876f7e4326e0e6` |
| [Measurement](measurement.json) | `4955a5084d55062b1196e0dba82c3ef7e80e8f9d7fdccc8f80b17ad578aca6df` |
| [Original archive](https://github.com/hculap/Proven/actions/runs/50646508453/artifacts/17384502720), inner tar.zst SHA-256 | `335c99008118be9bcf86317f4aa5fa6c857187a45422724cee66561e839d000d` |
| [Report](verified.json) | `b7d51ca7b893b389e64b78bdbde4a502e4bddc0a35228d778b920acba62e9090` |
| [Strict checker record](linked.json) | `c1b1a04a6015e35c633725dc19496b8558077e84a3e64a17cb6ad596fd3eb41c` |
| Inventory verdict, published and executed ELF | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |

## Observations

The [independent file audit](verified.json) matched 5,633 entries. The [program linkage](linked.json) matched the M3 action keys and inputs to this full program. The report lists eleven successful actions, including RattleTyping, RattleBodies, RattleTheorem, RattleVerdict and RattlePublish. Type and safety checks passed and the project axiom list is empty. The [formal review](../controls-r7/formal.md) identifies reuse, exact action records, dependencies and the scope of each typed implication. V01–V10 have checked proofs. The four HTTP content rows remain `UNVERIFIED` for proof and `PASS` for tests. The [operation map](../intent-r7/input-output.json) and [network observations](../intent-r7/README.md) cover validation and byte-level behavior separately.

All twelve PR tests passed. T10's only semantic kill was M-EXACT with V03 goal `returns-then-id-eq1-clause-balance`. Starting at (10, 4), reserving three units of product one requires (7, 4). The mutant leaves (10, 4). The [witness and compiler log digest](verified.json) are under `diagnostics.balanceMutation`. The unchanged control passed. M-BIND was rejected for an incorrect call, M-GUARD for the changed validator, M-SYNTAX was invalid and M-DEADLINE was a program graph error. These outcomes give no other semantic kill credit.

The [CLI observations](cli-ag04.json) cover all 55 T11 cases and 68 T12 cases. All 52 policy refusals with exit 3 recorded zero candidate launches. The [diagnostic review](../controls-r7/diagnostics.md) includes failures with evidence, unknown fields, timeouts, command priority and truncation. Two separate standalone jobs lost process observations. Both remain [failed](supplemental.md). See the [CI controls](../controls-r7/README.md) for positive and negative required status checks.

## Reacquisition

Use a full checkout with the acceptance queue history and an authenticated GitHub reader. The archive comparison below checks the original artifact independent of the current status.

```sh
set -eu
d=$(mktemp -d)
controller=8fecf7413ad33ff0c6328e4497876f7e4326e0e6
python3 -IB toolchain/cycle/measurement.py qualification 50646508453 "$controller" "$d/worker" >"$d/measurement.json"
cmp "$d/measurement.json" docs/evidence/qualification-r7/measurement.json
p="$d/worker/review/evidence/cli/work/project/out/p-a1e94487b725b703d82ce729d42fcbb6"
sha256sum "$p/report.json" "$p/bin/inventory" "$p"/strict/*.json
jq '.build | [.typeStatus,.safetyStatus,.axioms,.verdictSha256,.publishedSha256,.executedSha256]' "$p/report.json"
jq '.checks.tests[] | [.id,.status]' "$p/report.json"
jq '.checks.mutations[] | [.id,.status,.goal,.witness,.reason]' "$p/report.json"
jq '.properties[] | [.operationId,.propertyId,.proofStatus,.testStatus]' "$p/report.json"
```

At initial acquisition I ran the following live comparison before the next status was issued. A later check for the same source can supersede an earlier check in live queries. Preserve the historical record and compare the exact check ID `156278313051` separately.

```sh
sdk=docs/evidence/sdk-r7/descriptor.json
echo "88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024  $sdk" | sha256sum --strict -c -
python3 -IB toolchain/ci/qualification.py --directory "$d/worker/review" --measurement "$d/measurement.json" \
  --sdk "$sdk" --controller "$controller" --out "$d/qualified"
diff -r docs/trials/r7-eligibility/prerequisites "$d/qualified/prerequisites"
```

## Appendix C views

I reconstituted the complete PR run from the authenticated archive above. The operator inventory covered 2,813 files with map digest `a0229133691097e532ff29ae161c98327576f18075c556786a7351cc7a80a70c`. The [schema validator](../../../tests/report/README.md) returned [PASS on the recorded PR status](schema.json). The [separate release reader](../../../tests/release_views/README.md) checked every file and matched the JSON, Markdown, diagnostics and input views [without issuing a decision](views.json). Original and expanded release decisions remain `NOT_RUN` in this PR. Its empty SI01–SI05 release fields are expected. Supplying this PR report alone cannot authorize release.

[Claims and checks](claims.json) projects the four operations, A01–A06, property status, build actions, tests and mutations from the authenticated PR report. Paths within the projection are relative to the original run folder. Recreate it in the acquisition shell above.

```sh
run="$p"
jq -S '{run: (.run|{runId,scope,status,profile,target,transport,commit}),operations:.operations,assumptions:.checks.assumptions,properties:[.properties[]|{operationId,propertyId,actionId,assumptions,scope,required,proofStatus,testStatus,reason,dependencies,clauseSha256}], build:(.build|{exit,typeStatus,safetyStatus,axioms,executedSha256,publishedSha256,verdictSha256,actions}),tests:.checks.tests,mutations:.checks.mutations}' "$run/report.json" >"$d/claims.json"
cmp "$d/claims.json" docs/evidence/qualification-r7/claims.json
```
