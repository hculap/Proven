# R9 independent native Inventory review

**Historical base PR PASS for T01–T12. Release blocked.** The worker's `report.json` and `report.md:1–42,111–137,161–173` agree on scope `PR`, both release decisions `NOT_RUN` and pending gates. Two diagnostic branches in T12 lost copies of their decision receipts. The parent proof and strict receipts are complete. The [iteration amendment](../../POC-ITERATION-SCOPE.md) excludes R9 from either deferred trial.

## Scope and provenance

I checked [run 50800418236, attempt 1](https://github.com/hculap/Proven/actions/runs/50800418236/attempts/1) against source `eb28db19e760a4a5729c2cd87b154959b521aa1c` and controller `940cc744c01311062f124f8cf204626cf9c2978c`. The criteria are the source revision's `Proven-PRD.md` (SHA-256 `1eaa0df7502a518ffb4726e3a725693d674fcbe4428fda6334a5b58352ca8fdd`) and `Proven-Backlog.yaml` (`dda30fd5bfdc433f59ff17a74a92f97dd906424c82f220be570f5f895ef415e0`). PRD lines 689–704 and 922 separate the PR and release requirements. The later scope decisions remain binding.

I used the authenticated measurement and prerequisite subject as offline inputs. I checked Git objects, archive bytes, indexes, logs and transcripts with reviewed external readers in isolation. I ran no candidate code, verifier, service or trial. The frozen report, view and refusal readers came from `6623c8052fdf0f1a947bcb252dc5a8f9b33cbefb`. The independent checks included `tests/report/validate.py`, `tests/release_views/check.py run` with the run file map digest and `tests/refusal_audit/standalone.py --role base`. The CLI role on those same base captures exited 2. Additional checks decoded the checker frames, matched native test outputs, inspected sensitivity diagnostics and compared ordered raw server streams.

Archive paths below are relative to the retained review payload. `Q` means `evidence/cli/work/project/out/p-21b7031c08083bacf24ea54077301c4b`. `A` means `Q/generated/app`. The tables give SHA-256 values.

| Evidence | Digest |
| --- | --- |
| `measurement.json` | `b5ffe6d8aea83dfffc5eec0ac8e75db6ac6143da4b96b25c53e32ee41cafacbe` |
| `prerequisites/subject.json` | `0e0517f8c6855e2ac050443408542c7f439ede4b2174ff956d27e089131719cd` |
| Local `qualification.tar.zst` | `00ac0f97271ebd11723ef3699c6d9c51f491228f4cf16c6f915530e9a8d8a8b9` |
| Worker `checksums.txt`, 5,645 payload files | `8ac06da35653d9210bf331de24d4033ce03a4349dc019cdd72bc500ee51cb28d` |
| `Q/inputs.json`, value of `sha256` and `afterSha256` | `6f1bc18aa71b9a0322876ff7bb11dbaa6c71b162e65872ceab9eb85448a4fa9c` |
| `Q/report.json` | `110ec7b88f57e575e4751e89c6fdba5c656a4af97c2a5084c7b6c99ddf3240ef` |
| `Q/report.md` | `25d54f0db92e671314207bb05bc2a9ffbb93a90cb730657304f83428315797a0` |

The GitHub artifact digest `ab901174c1acc04e1e91bacec4de2c1cb9965c7d4480df1e49cf647d39e12f66` for ID `17460360671` is an external assertion in `measurement.json` and `prerequisites/check.json`. I did not independently download the GitHub wrapper. The [saved check](https://github.com/hculap/Proven/runs/156773062036) identifies the same admission, report and ELF. The saved `rules.json` requires `Proven / reviewed-acceptance` from App `15368` on main under active ruleset `30019232` with no bypass. This describes the retained snapshot.

The 3,545 Git blobs match the admission tree `bb376e5f33ced7a53dff6e60b54a325f4c249f82` in `prerequisites/decision.json` and the tracked input map in `measurement.json`. The operator record under `evidence/cli/private/records` matches all 2,813 files under Q. I reconstructed 266 inputs from 16 project, 230 authority, 14 generated and 6 toolchain entries. The prepared PR CLI and signed SDK CLI have different hashes in `Q/inputs.json` and `docs/evidence/sdk-r9/descriptor.json`. The descriptor identifies the same source. The PR supplies no installed SDK verdict.

## Proof, publication and strict acceptance

* **T01 and T02.** `Q/outside/T01/{cold.json,m0.tar.zst,replay.json}` links the cat, outside project, named network tests, four TCP connections including a timeout and faulty maximum goal to historical `gh-50549998132-1`. T01 reused 51 upstream actions. The broader program index contains 56 upstream cache hits. This run supplies no fresh bootstrap. `Q/outside/T01/host.json` and `evidence/machine.txt` show Linux x86-64-v3 with AVX2, four logical CPUs and 16,367,500 KiB memory, below PRD line 167's planning profile. `Q/outside/T02/comparison.json` covers 103 cases, 210 processes and 90 rejections. Both full generations match all 14 files and reordering changes only `sources.json`. The fixture `Q/outside/T02/T02/propagation/4` carries the changed quantity limit of 999,983 through the validator, AnTT and OAS.
* **Executed proof.** `Q/build/link/{program.json,engine.json,program/spawns.json}` joins the Bazel query and parameter files to 11 uncached local actions and 19 sources for `//app:inventory` with `--define checked=off`. The bodies and theorem consume the corresponding generated sources. The verdict consumes both outputs. Publication consumes only the verdict. The verdict, publication, `Q/bin/inventory` and observed production identity agree. Type and safety status are `PROVED`. The action graph and `Q/report.md:150–159,227–257` preserve A01–A06, the 12 pinned upstream exclusions and zero new program axioms. The host samples do not establish every Linux model premise.
* **T03 rerun.** A second program invocation in `Q/tests/unit/link/engine.json` has the same 11 action keys, input digests and products. Its serialized program record hashes to `bca761dea1d02d88356654c331368d33769f3cc6da093a06d329f0e551f2ef2a`, matching the test record. The test spawns, logs and XML under `Q/tests/unit/link` confirm both application tests (`domain_witnesses`, `typed_boundary`) and 13 runtime tests.
* **Checker.** I decoded all 28 entries listed by `checkerReceipts` in `Q/state.json` against their identity tables, requests, replies and consumed decisions. The 17 authorizations, 10 proof checks and one strict check have distinct request and nonce values. The proof checks comprise seven production, two counts and one pressure invocation. `Q/strict/1561509725129135799.json` binds exactly T01–T12, with T08 on the separate counts subject. The strict receipt matches `prerequisites/qualification.json`.

| Binding | Digest |
| --- | --- |
| Application body output `inventory.rtb`, `Q/report.md:248` | `c0d7e9ba51670d16be9d831c7326b29c30789bd1b4ea6033ec10de3170485851` |
| Application theorem output `inventory.theorem`, `Q/report.md:250` | `a60acbde01ec20bde0a3d8ca34676b7c59e11b77ec2a9fecc7c6ae584af24db4` |
| Production `Q/bin/inventory` | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |
| T08 `Q/tests/counts/link/products/inventory` | `c86802bfd4547183ece8f3f1eee00009634eb92bea7aa49fe643b39ddf609bf3` |
| T07 `Q/tests/pressure/link/products/inventory` | `55c822dd62000e1a755da19db21b0982dfeca3d4f2aea86faa94dcaf1857687a` |
| Prove `Q/acceptance/16863162229200215330/receipt.json` | `a8f20234958853c61ca9b6f7b4602972a76620f1ca25fd4c59b3da51f5f20189` |
| T03 `Q/acceptance/9717423654956871187/receipt.json` | `314190d221e8cd2f085b694706a99a117cb50f8af10ea91544b252bb3f01e11b` |
| Strict `Q/acceptance/1561509725129135799/receipt.json` | `34932a97ee0dd7689c9fa1c4339bf2af0cc5a580d5370e43fb8ed7657e0d430b` |
| Strict `Q/acceptance/1561509725129135799/final.json` | `093285abffc8126338b136285d8d7b97c2df10b39f2d3feb73b51b3d9db1b9e1` |

## Formal scope and sensitivity

`Q/report.md:43–109` binds 12 proved rows to the application theorem, including each formula, dependency set and action ID. Reservation covers V01–V08 and V10. Lookup covers V08–V10. `A/src/main.rt:122–195` keeps membership and availability inside the decision, debits only after the refusal check, validates ranges and commits only a reservation. V07 starts with typed candidates. All four HTTP content rows retain proof status `UNVERIFIED` and test status `PASS`.

`A/specs/Lib.antt:220–229,269–291` and `A/proofs/Lib.antt:8–12` connect induction over finite shared Step histories and the witnesses to initialization. The 12 seeded runs include both products, equality, refusals and a read after debit. The separate maximum example starts from invariant state `(0,1000000)` and reaches zero. It makes no claim that the initial inventory can reach that starting state. See also `A/src/witnesses.rt:23–54` and PRD lines 425–462.

`Q/outside/T03/replay.json` covers 16 controls across Inventory and Echo. I also compared the raw edits, spawns and compiler failures for all 13 negative Inventory controls and the unchanged rebuild. Each negative completed application bodies, failed the theorem and produced no publication. Key lines below refer to `evidence/sensitivity/inventory/<case>/link/program/launch.log`.

| Case | Edited site under A | Diagnostic and lines |
| --- | --- | --- |
| `contradiction` | `src/main.rt:124` | `reserve-o-requires-clause-arg_r`, 31 and 71 |
| `equality` | `src/main.rt:124` | `reserve-o-requires-clause-arg_r`, 28 and 66 |
| `clause` | `src/main.rt:126` | `returns-clause-step`, 29 and 109 |
| `induction` | `specs/Lib.antt:227` and `proofs/Lib.antt:8` | `returns-clause-history`, 30 and 52 |
| `handler` | `src/main.rt:536` | `returns-clause-applied`, 29 and 95 |

**T10.** The sole M-EXACT edit at `A/src/main.rt:138` replaces `available - quantity` with `available`. Bodies exited 0 and the theorem exited 1 on V03 `returns-then-id-eq1-clause-balance` at `Q/mutations/M-EXACT/link/program/launch.log:41,74`. The independent PRD line 681 witness gives stock `(7,4)` for `(10,4)` and request `(1,3)`. The edit would leave `(10,4)`, so `10 + 3 ≠ 10`. The compiler also found stock `(1,0)` and request `(1,1)`. The mutant was never published. Only this semantic edit counts as `KILLED`.

`Q/mutations/observations.json` and `Q/report.md:139–148` separately show M-BIND at line 188 rejected for `BINDING_CALLEE`, M-GUARD at line 166 rejected for `BINDING_GUARD`, M-SYNTAX `INVALID`, M-DEADLINE `ERROR` at program graph timeout and M-UNCHANGED `PASSED` with the production digest.

## TCP observations and route checks

Across T04–T09, I compared 2,986 responses in `Q/tests/independent/observations/<suite>/events.jsonl` with an independent model of framing, status, body, close and state. I matched the raw stdout and stderr streams to the live identities of 336 production sessions, 177 instrumented sessions and one pressure session.

* **T04–T06.** The Appendix A journey has 11 steps. The T05 corpus has 172 vectors plus follow-up checks. `Q/tests/independent/schema.stdout` records pinned `openapi-spec-validator` 0.9.0, three application operations and rejected description and range edits. The reference, generated, embedded and HTTP OAS bytes match. I checked the schemas, examples and status sets against the declarations.
* **T07.** All 144 split positions ran. Four timed reads expired in the allowed window. The separate pressure program recorded two send deadlines, each with short writes. The largest of ten recovery offsets was 0.010159 seconds after rounding. `evidence/permissions.json` and socket observations support loopback use during testing. They cannot establish continuous isolation.
* **T08.** I matched all 751 raw stderr traces in order by process to 747 exchanges and four interruptions, accounting for recovery before event logging in `tests/wire/suites.py:111–141`. Of 104 selected POSTs, 30 entered reservation once (22 successes, three domain 404s and five 409s) and 74 entered zero times. Interrupted inputs made zero calls. The handler control above, M-BIND and the T11 validator replacement (`toolchain/cli/acceptance/tamper.py:217–225`, `EVIDENCE_DRIFT`, exit 3) check separate failure paths. These observations supplement the typed dispatch proof.
* **T09.** The 1,000-request sequence on one process contains 600 reads, 14 successful writes, 186 conflicts, 100 unknown products and 100 range errors. Stock ends at `(0,0)` and one socket is present at both boundaries. Separate traces cover competing clients returning 200 and 409 and restart at the seed.

## T11, T12 and audit limits

The public and private copies of `Q/outside/T11/policy.tar.zst` and `Q/outside/T12/workflows.tar.zst` agree. Their indexes match all 3,434 and 6,199 regular members respectively. I checked the 17 further frozen archives in the CLI capture.

* **T11.** All 55 independent cases in `captures/` produced identified rejections. There were 51 fresh refusals without execution credit. The four in-run failures were `conflict-test`, `open`, `survived` and `timeout`. Overall, 52 exited 3 and one each exited 4, 5 and 6. The checks cover changed obligations and dependencies, disallowed settings, missing evidence, mixed identities, substituted ELF, stale inputs, open goals, a surviving mutant and timeout under PRD lines 697–702.
* **T12.** The CLI capture in `cli/captures.jsonl` has 68 invocations, 47 JSON and 21 text. All seven help pairs and stable fields agree. It covers exits 0 and 2–6 plus two stopped development servers. The 13 attached reports comprise two PASS, ten REJECTED and one WORKING. The JSON, Markdown and diagnostics agree on the observed outcomes.
* **N05.** Both maps reconstructed in every T11 and T12 report. Explicit limitations cover direct inventory for `escape-symlink` and `report.escape.json` and independent records for `input-generator`, `input-lock` and `replay`. Stable fixtures cannot establish two distinct physical reads under active drift. The missing-authority fallback at `tools/proven/src/host/refusal.rs:122–136,237–269` remains outside this result.

**Retention defect.** All 278 T11 report links and 236 of 238 T12 links resolve in the captures. Under `cli/commands/`, `report.working.json/report.json` (WORKING, exit 0) references missing `acceptance/5421916487989426596/receipt.json`. The `report.subset.json/report.json` rejection (`INCOMPLETE_STAGES`, exit 3) references missing `acceptance/8945236038858875631/receipt.json`. The reports and diagnostic outputs establish the T12 command outcomes under PRD line 675. The archives cannot independently establish these two inner checker decisions. Keep that limitation on F12/N05 archival coverage.

For a new candidate, retain the named checker session in `toolchain/cli/acceptance/workflow.py:177–189,233–234` while `attach()` still has the direct destination. Validate the relative receipt path and archive the complete matching directory under `cli/commands/<label>/acceptance/<request>/`. The temporary branches at lines 349–366 and 389 are removed by `pilots.py:308–315`. Check the new member ledger and both links after extraction. Preserve the historical captures unchanged.

## Decision boundary

The evidence supports the base criteria for G2–G4 and the T12 portion of G5 (PRD lines 728–733). This supports B08–B09, B13–B15 and the M2 and M4 exit checks within the archival limit above (PRD lines 608–610, 632–645). The report's gate states stand. The PR supplies evidence for F01–F03, F05–F13, N03–N04 and the measured N05 cases. F04 lacks the extension query. F14, F15, N01, N02, N06, N07 and G1, G5, G6 still require linked trial, reproduction or handoff evidence. `Q/report.md:279–288` records 196,868 ms full proof and 642,184 KiB peak. `evidence/cli/prove.metrics.json` samples 901,608 KiB for the wider session. This PR records neither bootstrap nor single-function recheck timing.

The [original installed developer review](../../DEVELOPER-ACCEPTANCE.md) remains valid for its [earlier scope](../../POC-DEVELOPER-SCOPE.md), including the provisional diagnostics limit. The [iteration decision](../../reviews/iteration-decision.md) applies immediately. [Developer replay](../developer-r9/dev/replay.json) records 163,264,790,203 ns and 172,163,869,637 ns for the changed and repaired Hello generations alone. Both exceed LAT01. R9 lacks qualifying LAT02–LAT04 measurements. This review grants no developer, latency, SDK, trust, agent or release approval.

Keep both trials on hold. A successor needs new reviewed pins and fresh affected evidence, including installed developer and latency measurements. T13 with V11 and T14 with independent clean reproduction and model-free extension replay remain outstanding. Under PRD lines 735–741, a release assessment now would fail. The sole PARTIAL exception concerns transport and does not apply.
