# R9 command and policy observations

Independent execution review by codex-oas_tests for `eb28db19e760a4a5729c2cd87b154959b521aa1c`. **F13, T12, F10, T11 and the B16 materials are verified at their individual scopes.** The policy cases exercised the standalone Inventory profile. Protected CI admission, a required external check, an independent extension and release decisions all require their own evidence.

The [measurement](../cli-r9/50800249727.review.json) covers [CLI run 50800249727](https://github.com/hculap/Proven/actions/runs/50800249727), job 156772253041, attempt 1. I checked the outer file ledger, the links from `p-e784fde80dedf0b83461fd8e40426a44` to both results and the indexed payloads of both nested archives. [The pins](pins.json) identify the exact 6,199 workflow and 3,434 policy files by their archive and index digests, with individual transcript, case and report digests for tracing decisions. The text workflow used `p-f310e7ae3490709109c18990cddee90f`, the JSON workflow `p-1d44dcdf041fe39aa2bb216d95708fcc`. Both selected the same production ELF as the outer run, SHA-256 `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`.

## F13 and T12

All 68 [§07.1](../../../Proven-PRD.md#071-cli-and-exit-codes) captures matched the original inventory. I checked every request, observed exit and pair of raw streams against the consolidated transcript. All seven help texts matched the JSON help after trimming outer whitespace. For the other 14 pairs I checked result headers, exit, identity, freshness, proof, completeness, decisions and the available ELF and listener fields. In failures I also checked code, severity, phase, message, suggestion, available goal and mapping fields. I substituted the corresponding workflow ID only where the two runs had different identifiers in a message or ELF path. Each workflow retained its own IDs, timings and evidence files.

| Command | Positive observation | Isolated negative and exit |
| --- | --- | --- |
| check | Development check and filtered reserve both passed without a verdict. | Malformed declaration, DECL_TOML 2 |
| prove | Strict program returned its run, PROVED and the bound ELF. | Default strict verification, reserve V03 OPEN_GOAL 4 |
| dev | Verified listener advertised 127.0.0.1 port 8080 and the same ELF. | Substituted ELF, ELF_MISMATCH 3 |
| test | Complete T03 through T09 on this proof. A T04 subset stayed incomplete. | Failed test, BUILD_FAILURE 5 |
| mutate | All six original control records complete on this run. | Equivalent edit, MUTATION_SURVIVED 5 |
| openapi | Generated and matched the same schema hash as prove. | Reference mismatch, OPENAPI_DRIFT 3 |
| report | Strict standalone PASS and a separate incomplete WORKING view. | Mixed T04 identity, RECEIPT_MISMATCH 3 |

Of 47 JSON and 21 text captures, 30 processes exited 0, 11 exited 2, 13 exited 3 and four each exited 4, 5 and 6. The controller terminated two live dev processes by SIGTERM after their successful STARTING events. Those process statuses are recorded as −15 separately. The later mandatory [developer workflow](../../POC-DEVELOPER-SCOPE.md) requires auto-reload. The [signed observations](../developer-r9/observations.json) cover that additional behavior.

The text commands used the application root and the JSON commands used explicit `--app`. The six other commands rejected `--only`. The supplied run IDs, missing and conflicting IDs, foreign run, missing proof, incomplete tests and escaped artifact paths yielded the expected distinct decisions. Adjacent priority pairs and the combined five-way failure preserved the individual diagnostics and selected the first applicable exit in 6, 3, 2, 4, 5 order. An unknown diagnostic and the real deadline both returned 6. The initially truncated 100 entries were recovered to 101 known failures with exit 4. The [diagnostic review](../cli-r9/REVIEW.md) documents the 13 report sets, raw locations and limits of attribution. A successful proof can remain visible during a failed test or mutation without conferring a successful command result.

## F10 and T11

The [§15.2](../../../Proven-PRD.md#152-ci-and-strict-mode-enforcement) alternatives accounted for 23 of 55 cases. I compared the actual edits, both sides of their input manifests, the process stages, attributed diagnostics and strict reports. All 55 reports rejected with the expected reason. The direct role used `reviews/inventory.json` and 114 observed invocations across these cases.

* All six alterations to protected meaning failed with 3. They removed the balance mapping or the induction dependency, replaced Balance by Unit, excluded exact stock by a strict inequality, changed an intermediate comparison or changed read access.
* All nine trust and completeness alterations failed with 3. The controls introduced an axiom, foreign declaration, disabled proof flag, unproved flag, missing module, missing test target, checked=take, bodies alone or a real passing filtered development result in place of full verification.
* Handwritten dispatch, wrong ELF, changed revision, a different successful report and a foreign T04 run ID each failed with 3.
* The three reviewed execution controls yielded reserve V03 OPEN_GOAL 4, a surviving mutant 5 and TIMEOUT 6. The final strict reports preserved these exits. V03 is OPEN on the unresolved obligation. A timeout does not establish a rejected theorem.
* The other 32 checks include stale inputs and bindings, extra writes, masked validation, input and report replay, conflicts, mixed results, path escapes, a changed exclusion and incomplete action evidence. The [per-case index](pins.json) gives the observed reason codes.

There were 52 exit-3 reports and one each for exits 4, 5 and 6. Fifty preflights rejected. The two ID conflicts and three execution controls passed preflight. The report conflict then failed through the refusal writer, so there were 51 refusal-root reports and four in-run rejections. Only the three reviewed execution controls registered application or verifier launches. The [independent refusal audit](../cli-r9/standalone-cli9.json) agreed. These observations concern the command gates. They grant no credit for the protected controller or branch settings.

For replay, authenticate the [CLI archives](../cli-r9/README.md) and check the regular files against their complete indexes. The original packer stores files only. A files-only reconstruction matched 53 of 55 because it lacked two empty directories. The trusted delta map and archive index both require zero files on exactly those two sides. The controller creates both sides in `toolchain/cli/acceptance/negative.py`. I restored those empty directories only in private scratch and reproduced the original T11 output byte for byte. The independent stream reader requires no such reconstruction. With isolated, index-checked copies and an empty directory check before creation, the original ledger replays use the following commands.

```bash
mkdir -p "$POLICY/captures/omit-module/after" "$POLICY/captures/replay/before"
python3 -IBS tests/policy/check.py "$POLICY/trusted.json" "$POLICY/captures" > "$WORK/t11.replay"
cmp "$POLICY/verified.stdout" "$WORK/t11.replay"
python3 -IBS tests/cli/transcripts.py "$FLOW/cli/controller.json" "$FLOW/cli/captures.jsonl" > "$WORK/t12.replay"
cmp "$FLOW/cli/verified.stdout" "$WORK/t12.replay"
```

Here POLICY and FLOW are separate private copies of the contents of policy.tar.zst and workflows.tar.zst. WORK is fresh scratch. Neither reader launches commands from the archives.

## B16 and the installed observations

Two [signed installation captures](../sdk-r9/qualification.json) from workflow 50803165632 separately recorded all seven commands. I checked each session and all 45 pairs of stream digests per installation. The seven help pairs matched the standalone wording. Seven invalid invocations per installation each returned 2. Stale receipt and ELF refusals returned 3 and a broken checked build returned 4. The clean Hello services and a full strict procedure ran on distinct installed runs. Hello and Inventory are different applications, and the prepared and signed hosts have different CLI digests.

The two project entry points, `AGENTS.md` and `CLAUDE.md`, match [APPLICATION.md](../../../APPLICATION.md). It documents both client conventions. The [portable skill](../../../skills/proven-endpoint/SKILL.md) describes prerequisites, edits, commands, stopping rules and the distinction between diagnostics and full verification. Its language notes pin upstream Rattle and AnTT. The [procedure evidence](../agent-r9/REVIEW.md) identifies 21 shared files and distinguishes earlier client discovery on identical bytes from execution on R9.

I matched the [troubleshooting guide](../../../skills/proven-endpoint/references/diagnostics.md) to the signed 50807289345 checks job 156796174308. The missing term at line 9 column 41 in the starter proof produced the recorded initial example goal and exit 4. Restoring the documented term passed both filtered and unfiltered checks with exit 0. None of the four development requests supplied a proof or executable. The [independent signed review](../developer-r9/review.json) covers the separate strict stages and failure controls.

For the [Inventory example and glossary](../../INVENTORY.md), the declaration, contract and proof match the measured source. I decoded the 29 T04 exchanges on two launches of the measured ELF and recomputed responses against the two starting balances, including exact depletion, rejection, the other product, the schema bytes and restart. These are execution observations. The glossary identifies V11 as extension-only. B16 covers resources for the subsequent task. F14, N06's independent trial, B17 and T13 remain separate decisions.
