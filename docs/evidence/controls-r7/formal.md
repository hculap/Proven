# R7 review of the acceptance checker and typed dispatch

**I found no unresolved defect in AIV01–AIV06, U01–U04 or the concrete proof bindings inspected here.** This finding is conditional on the premises below. Each measured application, command path and release needs its own evidence. This review grants no execution, policy, trial, CI or release approval.

I compared [R6](https://github.com/hculap/Proven/tree/e622f4cd2a2f13959a33a4510a006a1796a455c6) with [R7](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb) against [PRD §§09, 11 and 15](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/Proven-PRD.md), [AG05 and AIV01–AIV06](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/docs/POC-AGENT-SCOPE.md#L68-L99), [G7](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/docs/POC-SDK-SCOPE.md#L91-L130) and [SI02](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/docs/POC-TRUST-SCOPE.md#L34-L49). I checked the [R6 review](../controls-r6/formal.md) against both revisions and the [earlier checker analysis](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/docs/reviews/checker-verification.md) against the original evidence. I also reviewed the R7 decision captures and contributed to the R7 source comparison and MCP evidence readers.

## Scope of reuse

The Git trees for `acceptance` (`49be757f75ba62cdfeae1c478c537d194fd56a7b`) and `framework/specs` (`7d44917b92a9aae5f9228b783ac8e0e48e3f802c`) match in R6, R7 and the [checker build](https://github.com/hculap/Proven/tree/20fba450a6ca98df2703015e5ff583c78a00befc). The PRD, all three addenda and the checker lock match across R6 and R7. Within the earlier 223-path comparison under `acceptance`, `framework`, `runtime`, `examples/{inventory,echo}`, `tools/proven`, `toolchain/sensitivity` and `tests/{general,wire}`, 211 paths match and 12 differ. The comparison covers only these paths.

The changed product code concerns capture order, the boundary between JSON keys and string values, schema embedding and the audit of that embedding, and scratch cleanup and deadline log attribution in the host. I used fresh R7 application evidence for these bindings. The [host changes](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/host/build.rs) remain outside AnTT. This review gives no timeout or cleanup result.

## The checked decision

The [total evaluator](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/acceptance/src/main.rt#L813-L841) computes permission and stage failure from one packet. Its [return proof](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/acceptance/proofs/Lib.antt#L34-L42) supplies those equalities and the header to the [packet postcondition](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/acceptance/specs/Lib.antt#L34-L49). In [Decision.antt](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/acceptance/specs/Decision.antt) (D), lines 1563–1571 and 1638–1719 relate the receipt in both directions to the independently stated qualifications. A successful ordinary or authorization request grants no proof credit. A proof-only artifact has no test conclusion. Each tested level requires its own assessment.

| Claim | What the proof covers | Archived controls and limits |
| --- | --- | --- |
| AIV01 | D1386–1421 and 1599–1621 apply authenticity and verifier soundness to a matching derivation for each protected claim at the bound program. | Changed formulas, targets and arguments are refused. The interpretation must resolve each claim to the intended formula and implementation. |
| AIV02 | D465–479 and 735–754 preserve the exact ordered rows and each finite dependency path, including cycles, from independent roots and one-edge closure. | The controller refuses an absent edge and changed nodes. An import omitted from both views can be invisible. |
| AIV03 | D891–1023 require complete, executed production records at the current subject, a nonzero log identity and proof status for each claim. Structural status is confined to structural rows. | Missing, open, assumed, partial and errored proof cases are refused. A number identifying a log cannot authenticate its contents. |
| AIV04 | D368–418, 1354–1384, 1423–1430 and 1574–1621 bind each active insertion to a protected row and derive the historical result from local premises. | Missing or changed insertion rows are refused. The host must enumerate every actual insertion. See the overlap and redirection controls below. |
| AIV05 | D852–878, 950–988 and 1026–1348 link input scope, profile, revision, run, verdict, publication, live image and role-specific tests. | Mixed runs, substituted ELF identities and omitted checks are refused. The measuring process must supply authentic identities and ensure freshness. |
| AIV06 | D550–834 bound each allowed effect and preserve the protected world at every finite prefix. A separate owner transition requires distinct intent and verification identities, review of both worlds and a valid successor. | Local policy overrides and attempts to write protected objects are refused. Actual authorization, path confinement and effects require separate enforcement. |

The [locked checker](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/toolchain/cycle/acceptance.lock.json) matches the staged sources, invocation `e61dc357-ce81-4536-83bd-88141367b6a5`, raw action inputs, verdict, publication and tested image in run 50557174663. The command contains `checked=off`. The execution records show uncached bodies, program and validation theorem actions, verdict and publication. The binding lists no axioms. The named core, alloc and std exclusions and the 51 reused upstream actions in the lock remain premises.

I matched the archived request, expected reply, actual stdout, stderr and process exit for 152 typed and 26 malformed checker cases. The separate [protocol driver](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tests/decision/protocol.py) matches the driver digest in run 50559339909. Its 368 records also match. All six deliberate host-boundary probes can obtain a positive numeric result. Their subjects are a hidden import, a hidden insertion, a proof log, source drift, an unused subject and replay. This is a concrete limit of the supplied-identity model.

The R7 [prepared consumer review](prepared-review.json) for run 50646451915 covers 368 CLI and MCP calls in 12 groups. Of 970 checker requests, the controllers consumed 891 responses and deliberately lost 79. The [installed review](installed-review.json) for run 50650343600 covers 50 requests with 46 consumed and four deliberate losses. These are distinct from the 368 protocol cases. Missing or substituted checkers, lost responses and recovery are integration evidence within the recorded scopes. The prepared workers used two different machine inventories. Protected CI and release decisions need separate controls.

## Dispatch and reachability

In [Generality.antt](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/framework/specs/Generality.antt) (G), a declaration is a finite list of enabled keys with resolved types, valid access, grammar and compatibility witnesses. Its admissibility is independent of the generator's success. The [adapter boundary](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/framework/GENERALITY.md#L24-L75) includes parsing, registry identity and projection from protected inputs.

* **U01** derives coverage of the constructed plan, unique targets and the absence of extra bindings. Row alignment transports this result to the concrete plan (G595–685, 727–835, 1938–1958).
* **U02** proves selection relative to the independent route relation, unchanged argument forwarding and no domain call or commit on invalid or unmatched candidates. It requires a faithful projection and individually correct validators (G1043–1067, 1279–1295, 1595–1642).
* **U03** uses the initial invariant and local handler, typed-reply and safe-write proofs. Modeled event counts distinguish a single commit from no commit even when states are equal. Induction carries the invariant through every finite modeled history (G1711–1755, 1894–1936).
* **U04** requires a fresh admissible insertion, unchanged old validators and handlers, local proofs and aligned plans. For separately typed revisions it requires agreement under an embedding. Matched commands retain their behavior, including invalid candidates. Former misses and allowed methods can change. Restriction to old keys preserves the frozen history. Equality with the enlarged program requires unaffected commands throughout (G2121–2239, 2344–2368, 2605–2689).

G2771–2795, 2968–3057 and 3214 onward supply empty, singleton, distinct state and extension clients. I compared the actual TOML route sets and argument slots with the generated declaration, bindings, ordered plan, direct calls, return and commit sites, proof applications and compiler inputs. In unchanged Inventory, generated `app/src/main.rt` lines 544–551 require `G7Receipt` from the typed dispatcher. Generated `app/specs/Lib.antt` lines 782–785 and 1033–1056 connect the plan, selection, post-call effect and state to the shared theorem. The return proof uses `g7-certified`. Echo instantiates the same rules at generated specification lines 572 and 737.

[Inventory initialization](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/examples/inventory/state/Stock.rt#L4-L13) requires both coverage and history. The [concrete witnesses](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/examples/inventory/specs/Witnesses.antt#L40-L62) include separate traces from (10, 4), exact depletion of either product, reads, both refusal classes and invalid candidates. Generated specification lines 220–229 use the same Step in Run and the induction. The (0, 1000000) witness starts at another valid state. No seed reachability follows for that state. The [Echo witness](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/examples/echo/specs/Witnesses.antt) supplies a nested input and exact reply.

## R7 controls

**Sensitivity, run 50646451856.** I matched the two unchanged applications and every [one-at-a-time control](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/toolchain/sensitivity/cases.py#L43-L86) to its exact source edit, diff, binding diagnosis and compiler record. The 16 program invocation IDs are distinct. All 14 altered cases failed both application theorem actions, with no verdict or publication action for the altered program. Removing the shared dependency produced a rejected proof term, with `G.Instance` required where only the stock invariant was supplied. The remaining 13 produced named open goals.

| Alteration | Observed failure |
| --- | --- |
| Route omission and handler redirection | Coverage checks and goals in `proven_scan_1` and `proven_apply` |
| Changed argument, forbidden Inventory or Echo write, stuttering debit | Argument or result check and the dispatcher Step goal |
| Contradictory bounds and exclusion of equality | Theorem checks and the exact `arg_r` precondition goals |
| Missing decision and state-changing refusal | Source checks and reservation decision or rejection goals |
| Missing balance, induction or witness link | Projection or integrity checks and the Step, History or examples goal |

An open goal alone establishes neither impossibility nor a concrete counterexample. These controls do not replace M-EXACT or its balance witness.

**History, run 50646451853.** Both stage-zero receipts match their corresponding unchanged sensitivity receipts. Inventory adds `alpha`. Echo adds `alpha` and then `zulu`. At each step I checked the insertion index, frozen declaration and typed digest, prior keys, operation projections, body and call identities and each historical proof dependency. The [predecessor checks](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/action/binding/history.rs#L26-L68) rejected both missing and substituted records at every step. The final specifications invoke `G.historical` at Inventory line 1111 and Echo lines 853 and 1077. The archives bind the final programs and record 15 and 228 matched exchanges respectively. The intermediate Echo stage supplies a predecessor. I claim no independently built intermediate ELF.

**M3, run 50646451880.** The two identical T02 generations match the unchanged Inventory file map. The two executions of each of 103 recorded generator cases agree on fixture hashes, outputs, process status and diagnostic bytes. The overlapping literal and template cases returned `DECL_OVERLAP` with exit 2. Production Inventory has the same ELF digest as the unchanged sensitivity control. I matched launch and live identities to the indicated role in T04–T09. T08 used a separately instrumented binary. T07 also used a separate pressure fixture. The T09 count includes 1,009 exchanges and two contender records. Instrumentation and wire evidence remain tests.

**Samples, run 50646451865.** The Echo ELF matches the sensitivity control. The wire record has 220 matched exchanges and explicitly retains `UNVERIFIED` proof status for wire behavior. Hello's probe records the expected greeting and checked image digest. Its summary gives less independent process detail than Echo's live-identity stream.

**Capture order, run 50646451889.** The [binding reader](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/action/binding/proof.rs#L105-L157) follows template position. For `/pairs/{z}/{a}` the declaration and proof link use unsigned `z` then signed `a`. Only `instance.json` changed in the reversed control. The auditor refused it with `different concrete proof binding` on `pair`. I checked 31 exchanges including swapped valid values, signed and unsigned boundaries and overflow.

**Member names, run 50646451882.** The [reader](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/runtime/src/json/reader.rt#L157-L170) applies the 256-byte restriction to decoded string values. The [generator](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/generation/server.rs#L109-L128) switches above 8,192 bytes to UTF-8 bounded parts. The [independent audit](https://github.com/hculap/Proven/blob/7401ad6ebaa7fc51324fbec66a004ba59309ebcb/tools/proven/src/action/binding/server.rs#L179-L207) reconstructs the body from the schema. I joined the three literal payloads of 4,096, 4,096 and 2,014 bytes and matched both schema files and the HTTP body. SHA-256 is `c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116`. The archive records 29 exchanges. The 257-byte member series retains its `OBSERVED` classification. The raw capture alone does not grant a policy decision.

## Limits

The proof boundary starts with typed candidates and measured records. It depends on authentic evidence, faithful digest identities and their interning, sound compilation and the approved interpretation of contracts. Parsing, HTTP, JSON, direct process entry counts, the Rust caller and generator, independent input enumeration, filesystem and kernel behavior, process isolation and external CI remain trusted or tested. The regression fixtures cannot establish T13, T14, Voting or a benchmark result. Each application needs its own approved formulas and witnesses, historical proofs where applicable, actual proof and publication actions, executable identity and both report views with their limits.

## Evidence pins

I read the original compressed archives offline against the supplied acquisition receipts, checked each inner archive digest and its complete checksum manifest, and compared the reported builds with raw action and test logs. I executed no archived code. This was an independent read of already acquired bytes. Counts exclude `checksums.txt`. The two earlier runs supply the original checker and protocol evidence. All six application archives identify R7 and input map `f0c4953a8f5bdc4741cf724f5115e403c781b48b21d0ddb53c2fc91850999cec`.

| Archive and run | Files | SHA-256 of `.tar.zst` | SHA-256 of acquisition receipt |
| --- | ---: | --- | --- |
| [acceptance 50557174663](https://github.com/hculap/Proven/actions/runs/50557174663) | 771 | `10f00dd2b1ae6d35e9cd6219d836edd4e8c694f253eae5a3e8d39d6f1cc70c17` | `8e6e06067d8495c91c36c1d91ba116190dd92956d2f38730ec0bff07a4219c00` |
| [controller 50559339909](https://github.com/hculap/Proven/actions/runs/50559339909) | 1684 | `1051bbf3d4cdb9c62598af3aefb51f29b4ab8b07c2bacacbe5d501c48e010270` | `112b408eb6ff0cb3776f1b3c947e46481d9eea3b57f38f730a15a829da85cb0c` |
| [history 50646451853](https://github.com/hculap/Proven/actions/runs/50646451853) | 449 | `d8a1ead293248fa1d1a17c3fae82d7e2e8a8effcd677e386b61ac2841bcc2845` | `138ddfe42280f59c9fe4d9f170ce075b2876223a87a2f93e04e538d98ddabb77` |
| [sensitivity 50646451856](https://github.com/hculap/Proven/actions/runs/50646451856) | 1123 | `51a7fd87d1d51bf4a51fee76e496735b7b55a849c203e26638e02c6a12396816` | `71f8529b182f91b7a87301c0b4792c0830850dc20f595ff4137d33c8334b10cf` |
| [samples 50646451865](https://github.com/hculap/Proven/actions/runs/50646451865) | 200 | `3e96be9b6e1178750ab50ccfa5c03710582f312cc19900661847de2d858d6228` | `438ade8bbb058f15226d7a0caa50a928b5cb8191bfa76bf224e02b706e63a4fc` |
| [m3 50646451880](https://github.com/hculap/Proven/actions/runs/50646451880) | 2347 | `9d1dfea2151061be38ecfbf7c6b905c15f0892725f3c1d46ae455a73f2e30e1a` | `6edb594dc3e581da6696e481c268a6511400a99397201db3302315b1d69b8b60` |
| [pathorder 50646451889](https://github.com/hculap/Proven/actions/runs/50646451889) | 186 | `c014abc5bfa4d68001f1aed777aaa856c3a483492819b8d89bcae074b061d674` | `8788d3e30203b5efa3d640f002f0aa3e411da83174d1edb744d3466392f7de39` |
| [membernames 50646451882](https://github.com/hculap/Proven/actions/runs/50646451882) | 165 | `8f3b41d4a16ca521ea090a7a61c7b464da5fa0d4bd1f4c3bfa3f953c61e77370` | `e82768b1d985b4229aee5ac1ba28b00b0de838eab5f7dc4a81408a1e13d0867b` |

| Subject | SHA-256 |
| --- | --- |
| D | `0d68a20d0043359c059e54ad154ec53539cae07b8f8e145bd51051d8105c516c` |
| G | `23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648` |
| Checker binding | `1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67` |
| Checker ELF | `c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d` |
| Protocol summary | `90ec9db71f9244b0ad84276acf94f5b64c1be6d4dcc8db1696f483939fc8d377` |
| Prepared consumer review | `e9da05a136716eb2df035354db524c5f040d902391dfa6ce94db630dd78fe859` |
| Installed consumer review | `e1182c8e7157a16ad7b8bb452eadc6bd1844a9d0ab3fd048f7449cac45569402` |
| History Inventory ELF | `f9044f72d8bf57984925760553e84227965ffd272c63095e4a922ba7982d8791` |
| History Echo ELF | `948dbf913e13aea20ade7b6f3ab02888055e42ec812533372e9b4dad67946d7d` |
| Sensitivity Inventory ELF | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |
| Sensitivity Echo ELF | `f885cb5edcc469d1e0f17a786bebeb26dd5d2c5ea640c0fb48206d3ff2281801` |
| Samples Echo ELF | `f885cb5edcc469d1e0f17a786bebeb26dd5d2c5ea640c0fb48206d3ff2281801` |
| Samples Hello ELF | `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` |
| M3 production ELF | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |
| M3 Counts ELF | `c86802bfd4547183ece8f3f1eee00009634eb92bea7aa49fe643b39ddf609bf3` |
| M3 Pressure ELF | `55c822dd62000e1a755da19db21b0982dfeca3d4f2aea86faa94dcaf1857687a` |
| Capture order ELF | `f9b8ae70f61631be19b33e9d9ad532c5db5a978a0910503ed829f08efeedaa31` |
| Member names ELF | `7e5cfd846c913fb5b987f4f2651a00332b2def2b987f1cb91a130b876f30450d` |
