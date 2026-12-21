# R9 acceptance proofs and their use by the host

**The retained R9 evidence supports AIV01–AIV06 within the model and assumptions below. AG05 remains open at the level of complete consumer coverage.** I found no mismatch between the reviewed theorem inputs, action records, published bytes and corresponding checker receipts. This assessment gives no authority to run a trial or release a product.

I reviewed [R9 source eb28db1](https://github.com/hculap/Proven/commit/eb28db19e760a4a5729c2cd87b154959b521aa1c) against [R8 source 7dde374](https://github.com/hculap/Proven/commit/7dde37421827058d57ae24aa291c838d573a4dab), the [PRD](../../../Proven-PRD.md#10-trusted-computing-base-and-limits), [agent obligations](../../POC-AGENT-SCOPE.md#L68-L99), [SDK](../../POC-SDK-SCOPE.md#L91-L129), [trust](../../POC-TRUST-SCOPE.md) and [developer requirements](../../POC-DEVELOPER-SCOPE.md). I performed a separate offline reconstruction from the captured bytes. I previously contributed to the checker, generality proof, watcher and collection tooling. The [independent checker review](../../reviews/checker-verification.md) and [R8 assessment](../controls-r8/formal.md) provide separate scrutiny of the unchanged proof base. My replay gives no owner or second-person approval of my own changes.

## Verified computation and assumptions

The [total evaluator](../../../acceptance/src/main.rt#L811-L841) computes permission and failure from one decoded packet. Its [return proof](../../../acceptance/proofs/Lib.antt#L34-L42) supplies the header, permission and failure equalities to [Finish](../../../acceptance/specs/Binding.antt#L27-L40). The [postcondition](../../../acceptance/specs/Lib.antt#L35-L49) requires a certificate with the computed receipt, equivalence to the qualification rules, consequences of admission and the finite-history property. The caller cannot set the answer. Framing and I/O in the unconfined entrypoint remain outside this typed result.

Line references below are to [Decision.antt](../../../acceptance/specs/Decision.antt). The proofs apply to arbitrary well-formed protected worlds. The host chooses the actual world, revision, request and evidence.

| Rule | What follows | What the operator must establish |
| --- | --- | --- |
| AIV01, lines 1386–1421 and 1585–1621 | Coverage, authenticity of each recorded derivation and soundness for its bound program and node yield every required contract. | Fix the intended interpretation of each formula and the handler, arguments and evidence to which it refers. A true numeric comparison alone cannot establish that interpretation. |
| AIV02, lines 465–479 and 735–754 | Permission preserves the exact ordered protected rows and every node reached by a finite dependency path. | The baseline independently contains the roots and resolves each outgoing dependency. Identical omissions on both sides are invisible. |
| AIV03, lines 891–1023 | Every required proof row has a matching, complete, executed production proof and log. Structural rows cannot replace proof rows. Extra or absent rows fail. | Authenticate full-program actions and their coverage. One theorem action can justify many keyed claims. |
| AIV04, lines 368–418, 1354–1384 and 1423–1430 | Active insertions have specific protected nodes. Local facts invoke [historical preservation](../../../framework/specs/Generality.antt#L2605-L2645) with a frozen original, embedding, agreement, admissibility, unchanged old behavior, new local contract and aligned plan. | Enumerate every insertion and authenticate each predecessor. A fresh route can change a previous miss. Preservation concerns old matched operations under the stated hypotheses. |
| AIV05, lines 852–878, 950–988 and 1026–1348 | Assessment binds project, profile, inputs, revision and run to the verdict, publication, live image, tested payload and ordered role traces. Auxiliary roles have their own prescribed identities. | Measure the actual actions, processes, child runs, logs and SDK. Rehashing an unrelated artifact consistently in both supplied records would not establish provenance. |
| AIV06, lines 550–834 | For any finite sequence, permission bounds effective actions and preserves the protected world at every prefix. Refusal leaves it unchanged. Owner transitions require separate evidence and distinct reviewers. | Authenticate grants, object classes, aliases, confinement, actual effects, revocation and human identity. The theorem covers the modeled interface only. |

[Stage selection](../../../acceptance/specs/Decision.antt#L1532-L1719) separates authorization, display, proof, strict profile, native release and public release. The artifact-only case explicitly excludes all three assessment decisions. The original A01–A06 assumptions still cover intent, AnTT and its libraries, trusted build inputs and compilation, Linux and x86-64-v3 behavior, generator and attribution, and integration. Additional dependencies include authenticated acquisition, collision-resistant digests, faithful typed interning, private operator state, filesystem integrity, process isolation and external CI. The Rust host, cache, parser, HTTP bytes, model behavior and unrestricted shell actions receive no formal guarantee.

## Actual checked program

The acceptance and framework specification Git trees at checker build `20fba450a6ca98df2703015e5ff583c78a00befc`, R8 and R9 are respectively `49be757f75ba62cdfeae1c478c537d194fd56a7b` and `7d44917b92a9aae5f9228b783ac8e0e48e3f802c`. R8 and R9 also have identical checker adapter, binding reader, generator, runtime and Inventory, Hello and Echo inputs.

I joined the [locked build](../../../toolchain/cycle/acceptance.lock.json) to its nine staged files including the build rule, eight compiler sources, actual argv, graph actions, event stream, execution inputs and outputs. Invocation `e61dc357-ce81-4536-83bd-88141367b6a5` executed five successful uncached actions for bodies, program and validation theorems, verdict and publication. The verdict consumed the program body and theorem. The publish action copied that verdict into the executable. No axiom flag appeared in these spawns and the binding lists no axioms. The validation theorem action is separate from the program theorem consumed by the verdict.

At [upstream 3237c14](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/checked.bzl#L24-L31), `--define checked=off` bypasses retrieval of released proofs. The independent upstream preparation log shows 51 cached Rattle actions and five cached helper actions. The authenticated library cache and the listed core, alloc and std exclusions remain trusted.

| Captured input or result | SHA-256 |
| --- | --- |
| Decision.antt | `0d68a20d0043359c059e54ad154ec53539cae07b8f8e145bd51051d8105c516c` |
| Generality.antt, original and staged | `23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648` |
| Checker lock | `711fd07cdca7728ef0a4a22dc0e2ade390f0312594322a5cddd950e1a700df78` |
| Checked binding | `1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67` |
| Execution log, checked/spawns.json | `175b756b2cff7fd414f56b8b4e35a016cbcf4287939d006964d5d453425930d8` |
| Verdict, publication, archived and exercised checker ELF | `c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d` |
| Signed R9 SDK lock containing the checker, binding and lock | `9614b2f378023469669489542c706e5e0651ef54e629821d5331d250dea98abc` |

For each captured vector I matched raw input, expected and actual output, stderr, exit and recorded digest. The checker job contains 152 typed calls and 26 framing refusals. The independent controller job contains 368 cases, including 41 framing refusals and six deliberately accepting host-boundary probes for hidden imports, hidden insertions, proof logs, source drift, unused subjects and replay. Those probes illustrate external obligations.

## R9 host and observed consumers

The [host](../../../tools/proven/src/host/gate.rs#L89-L249) constructs the reviewed and measured scopes separately. It checks the request, measures again and [consumes the pending decision](../../../tools/proven/src/checker/mod.rs#L139-L229) for the same stage. The [authority projection](../../../tools/proven/src/host/model.rs#L226-L361) commits to protected dependencies. The [build path](../../../tools/proven/src/host/build.rs#L804-L1036) checks the source closure, replays the actual graph, binds logs to each node and obtains stage 3 before promoting a staged image into the client directory. Reuse requires another stage-3 decision. [Strict reporting](../../../tools/proven/src/host/strict.rs#L141-L295) additionally checks the full roster, tests and mutations and consumes stage 4. A working report only requests display.

For the following selected records I independently reconstructed the canonical [wire request](../../../acceptance/README.md#L44-L114) and typed identity table from each archived invocation. I checked the session and response, exact stage, challenge, checker pins, process status and hashes of the seven files in each terminal record. For exported receipts I also matched the invocation and final hashes. The 363 selected requests have 363 distinct request IDs and nonces. Counts are requests, including preparation and polling, rather than user commands.

| Original capture | Authorize | Display consumed | Proof | Strict profile | Refused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Prepared MCP workspace, including CLI setup | 31 | 21 | 8 | 0 | 0 |
| Signed SDK installation, first exported records | 26 | 0 | 11 | 1 | 0 |
| Signed SDK installation, second exported records | 26 | 0 | 11 | 1 | 0 |
| Signed developer checks | 21 | 4 | 0 | 0 | 0 |
| Signed watched service | 9 | 0 | 3 | 0 | 0 |
| Signed background jobs | 19 | 155 | 3 | 0 | 1 |
| Signed strict build | 9 | 0 | 3 | 0 | 0 |

* The [MCP capture](../mcp-r9/README.md) contains 60 sealed private requests and 39 matching exported receipts. Its prepared CLI hashes to `625d1bd22b44ea894ee4ce29bcd6106353a355be8c94d2f0888532ad86775843`. R8 has the same stage counts. The real Inventory world has 28 rows for four declarations, twelve dispatch claims and twelve operation-specific property rows covering V01–V10. Hello has nine rows. I matched the key sets to both source catalogues.
* The [signed installations](../sdk-r9/REVIEW.md) use CLI `601b547a3cb25206b047aea46044703c44a0d9ca82488e9ebd066c383337a11a`. Each has 38 exported requests, including one strict **standalone** assessment. The three required Hello check keys were 1001, 1002 and 1003. These counts exclude private calls without a run export. They give no B15 result.
* The [developer capture](../developer-r9/observations.json) binds [run 50807289345](https://github.com/hculap/Proven/actions/runs/50807289345). I matched its four original ZIPs, compressed members and checked file inventories to the acquisition receipts. All nine proof decisions joined the verdict action, publish action and published ELF. [Warm checks](../../../tools/proven/src/host/incremental.rs#L127-L241) use a narrower development integrity check and return incomplete status. That lane issued no proof decision or publication. A strict build requires a full verified artifact. The distinct stage 4 belongs to strict assessment.
* The [background worker](../../../tools/proven/src/host/background/worker.rs#L168-L236) runs a separate full build after its incremental trial and checks active scope and predecessor before promotion. Three of six completed jobs retained decisions. The failed, cancelled and superseded jobs had no verdict or client publication. One display request with changed inputs and specification was refused at authority checking. [Reuse](../../../tools/proven/src/host/background.rs#L292-L325) requires the operator completion record. The [installed watcher](../../../tools/proven/src/host/watch.rs#L137-L192) rechecks an existing first image or proves a new one, then [checks the actual process](../../../tools/proven/src/host/watch/service.rs#L173-L242). Its three successful starts used distinct proof decisions. Sampling and shutdown remain host behavior.

## R8 and R9 application comparison

I compared 33 program links per revision in the seven paired workflows below, including repeated fixtures and separately instrumented builds. The paired source maps, action counts, failing target sets and successful theorem, verdict and publication action keys and ELF digests matched. Each invocation ID changed. The 16 successful builds per revision each have 11 uncached application and runtime actions. The other 17 stopped before verdict and publication. These include the 14 deliberate sensitivity changes and, in the MCP workspace, the rejected proof, syntax and exact-stock controls. A syntax failure earns no semantic kill.

* The 14 sensitivity changes match their recorded edits and binding violations. Both application theorem targets failed each time. Removing the shared proof dependency produced a rejected proof term. The other 13 left open obligations. The unchanged controls matched the production Inventory and Echo images.
* [Generality.antt](../../../framework/specs/Generality.antt) constructs coverage for a well-formed declaration, selects and validates modeled inputs, and composes the initial invariant and local handler obligations over finite histories. Its extension theorem requires the additional predecessor facts above. In the history captures I checked Inventory's one insertion and Echo's two, including preceding declarations, typed identifiers, order, old projections, symbols and body digests, and the final compiled proof dependencies. All three missing and three substituted predecessor controls were rejected. Final services recorded 15 and 228 exchanges respectively. Echo's middle declaration supplied predecessor evidence only.
* All 103 T02 pairs per revision agreed on inputs, outputs, diagnostic bytes and status. T04–T09 recorded passing results against the separately identified production, pressure and instrumented images. The Echo sample recorded 220 matches. The reversed capture control produced an `instance.json` binding violation for `pair`, with 31 successful original exchanges. The 29 member-name records retain their original `OBSERVED` classification. These are execution observations.

## Remaining acceptance evidence

[Installed substitution controls](installed-review.md) separately cover the tested Hello CLI and default read-only MCP actions. The [original missed intervention](incident/README.md) earns zero refusal credit. The [consumer matrix](../../../tests/decision/consumers.md) still needs its own review of granted CLI and MCP paths, missing or swapped checker and lost-result cases, including applicability to the changed background, strict-build and reload paths. Positive developer exercises alone do not discharge those controls.

Protected R9 qualification, the external status decision and its adverse controls require distinct evidence. This review supplies no T13 or T14 result, G7 independent project trial, G8 benchmark result or final gate decision. The [release operator](../../../tools/proven/examples/adjudicate/release.rs#L202-L266) must separately consume a native or public release decision on the authenticated dossier. Neither level was exercised in this selection. The [SDK qualification](../sdk-r9/qualification.json) covers a signed candidate. It cannot grant either release decision.

## Original acquisition pins

I used local, previously authenticated captures only. I hashed the original compressed archives, checked every member against the closed checksum lists and matched the extracted records. The seven R9 application archives have 7,491 entries in total excluding the checksum lists, each carrying the same 3,545-file source inventory with SHA-256 `c6187321048f0ab6b07609075fe800ac17dba5cab8bf30267a385369405f81db`. I also rechecked the seven [R8 archive and acquisition pairs](../controls-r8/formal.md#evidence-pins). No archived code was executed. The table covers the checker, protocol and application records. Signed installation and developer records have separate receipts linked above.

| Workflow and run | Files | SHA-256 of compressed archive | SHA-256 of acquisition receipt |
| --- | ---: | --- | --- |
| [acceptance 50557174663](https://github.com/hculap/Proven/actions/runs/50557174663) | 771 | `10f00dd2b1ae6d35e9cd6219d836edd4e8c694f253eae5a3e8d39d6f1cc70c17` | `8e6e06067d8495c91c36c1d91ba116190dd92956d2f38730ec0bff07a4219c00` |
| [controller 50559339909](https://github.com/hculap/Proven/actions/runs/50559339909) | 1684 | `1051bbf3d4cdb9c62598af3aefb51f29b4ab8b07c2bacacbe5d501c48e010270` | `112b408eb6ff0cb3776f1b3c947e46481d9eea3b57f38f730a15a829da85cb0c` |
| [history 50800249698](https://github.com/hculap/Proven/actions/runs/50800249698) | 449 | `b0b4f00204a65ccf9e2f238275a9518fde432f08d8a7a2efd213aad381c86668` | `14705e97401747be0278b98282eb8ce11eeee143ba07f206bf3c3576dbef379f` |
| [mcp 50800249702](https://github.com/hculap/Proven/actions/runs/50800249702) | 3021 | `c3257e4669e6f896705b2a3b6bbf7c0b41224ff5a75a38fde31db721c148546c` | `3d5f3647742c4393ade04b5728e5003bb143606c66852a6af7a8d09806059ba9` |
| [samples 50800249767](https://github.com/hculap/Proven/actions/runs/50800249767) | 200 | `b0306a63caa98c99a00d031f7918e14aa461ee8c20f963edb60181f19a2138a6` | `04fcb9ed7424849306789aca65cf9c766a431cd1e62fe981796f7ab3ded69312` |
| [membernames 50800249768](https://github.com/hculap/Proven/actions/runs/50800249768) | 165 | `d8fac9568dafabf4c7bd061b4f19d846136fa04f75ef381e18f3daf0801dd386` | `7137931e0744dd82a31d482b400a9b879ab58d0db6ab086ff970566f639622bb` |
| [sensitivity 50800249793](https://github.com/hculap/Proven/actions/runs/50800249793) | 1123 | `e2a9154ae5f7c99c5c0953ddeaa927446ca893f34eb39235ab8ca26d3263dfa7` | `06b3cabf1ea94f32117b489b4e3a9c1a5f4b466f057f5325aefc7c1f6f6cab3d` |
| [m3 50800249794](https://github.com/hculap/Proven/actions/runs/50800249794) | 2347 | `37b89fbae1711488134d58a658f59da7e7bede09744c67a8f616965bd738a64d` | `839a0eeac4ac13d7cfe86e945ea65992c5c7cec809d55511471edfcee6ff21f0` |
| [pathorder 50800249838](https://github.com/hculap/Proven/actions/runs/50800249838) | 186 | `f6b2bc9525827559c02e77373ecb68053ade186ef62e6999b82d29f87d6a3090` | `ef53846310c2a0c9c8bf86762d80d4906f001e66c8e7d81ab8df8a03371e8a32` |
