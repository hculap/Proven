# R8 acceptance and dispatch review

**No unresolved defect found in the reviewed AIV01–AIV06 implications or U01–U04 bindings under the assumptions below.** This is a supplemental technical review. AG05 also requires separate evidence for every actual CLI, MCP and protected CI decision path. This document grants no authority to run an experiment or publish a release.

I compared signed source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb` with `7dde37421827058d57ae24aa291c838d573a4dab` against the [agent obligations](../../POC-AGENT-SCOPE.md#L68-L99), [SDK scope](../../POC-SDK-SCOPE.md#L64-L155), [trust scope](../../POC-TRUST-SCOPE.md) and [PRD](../../../Proven-PRD.md). I previously reviewed the [R7 proofs and controls](../controls-r7/formal.md), contributed to earlier source comparison and MCP evidence tooling, and reviewed the separate R8 Voting development scope.

## What carries forward

The PRD, all three additions, acceptance sources and [checker lock](../../../toolchain/cycle/acceptance.lock.json), framework, runtime, Hello, Inventory and Echo sources, checker adapter and generator match R7. The acceptance and framework specification trees also match checker build `20fba450a6ca98df2703015e5ff583c78a00befc`. Their Git tree IDs are `49be757f75ba62cdfeae1c478c537d194fd56a7b` and `7d44917b92a9aae5f9228b783ac8e0e48e3f802c`. The two Rust changes below require fresh host evidence.

The [total evaluator](../../../acceptance/src/main.rt#L813-L841), [return proof](../../../acceptance/proofs/Lib.antt#L34-L42) and [packet contract](../../../acceptance/specs/Lib.antt#L34-L49) connect the executable result to the independently stated qualifications in [Decision.antt](../../../acceptance/specs/Decision.antt) lines 1563–1571 and 1638–1719. Authorization alone earns no proof or test credit. A proof receipt alone gives no execution result. The following claims retain the [earlier assumptions](../../reviews/checker-verification.md).

| Rule | Argument in Decision.antt | Remaining dependency |
| --- | --- | --- |
| AIV01 | Lines 1386–1421 and 1599–1621 transfer authenticated, sound derivations to the protected claims for the selected program. | The host must bind each intended formula and handler correctly. |
| AIV02 | Lines 465–479 and 735–754 preserve ordered obligations and every finite dependency path from independent roots. | The external dependency enumeration must be complete. |
| AIV03 | Lines 891–1023 require complete production records and current proof status. Structural checks cannot satisfy a proof row. | Log identity requires an authenticated log. |
| AIV04 | Lines 368–418, 1354–1384 and 1423–1430 require the protected insertion row and preservation premises for each extension. | Every real insertion must appear with a valid predecessor chain. |
| AIV05 | Lines 852–878, 950–988 and 1026–1348 bind scope, profile, revision, run, verdict, publication, live image and required tests. | The host must measure the right objects and enforce freshness. |
| AIV06 | Lines 550–834 preserve the protected world at each finite authorized prefix. Owner transitions require distinct reviews. | The real enforcement boundary includes the operator, effect checks and confinement. |

I checked the locked checker archive again. The eight staged source identities, five uncached successful actions, program and validation theorem targets, verdict, publication and measured program agree. The binding lists no axioms. The compiler, core, alloc and std exclusions and 51 reused upstream actions remain premises. I matched the raw input, expected and actual output, stderr and process exit for 152 typed and 26 malformed checker cases, then all 368 independent protocol cases. The six positive host-boundary probes cover a hidden import, hidden insertion, proof log, source drift, unused subject and replay. They demonstrate limits of evidence supplied to the checker.

## R8 host and application evidence

* The [response reader](../../../tools/proven/src/action/binding/server.rs#L146-L186) counts flat path and query scalars plus one whole body if present. A general handler carries one argument object. This matches the [argument builder](../../../tools/proven/src/generation/mod.rs#L301-L322) and [renderer](../../../tools/proven/src/generation/server.rs#L255-L275). I checked the result selectors and arities for all 17 handler arms across 11 archived builds, including repeated fixtures and separately instrumented controls. Each carried one argument. The [reader test](../../../tools/proven/src/action/binding/tests.rs#L44-L114) supplies additional shapes in source. Neither those examples nor this static check establishes the two-scalar T13 experiment.
* The [refusal recorder](../../../tools/proven/src/host/refusal.rs#L1-L158) measures before and after the refused request and uses the independent record for expected files. When authority is unavailable it limits collection to the direct manifest and current CLI where readable. The [decision path](../../../tools/proven/src/host/gate.rs#L39-L78) still requires current-source equality. Observed bytes give no result for a disputed build. These checks cover source. A complete refusal audit requires the actual disputed files, independent anchors, report views and logs.
* The [shared proof](../../../framework/specs/Generality.antt) still requires aligned plans and complete unique bindings for U01, valid candidate projections and faithful argument forwarding for U02, and the initial invariant, typed replies and local write proofs for U03. U04 requires fresh admissible insertion and preservation of old handlers and validators under the appropriate embedding. Former misses can change. Preservation for the enlarged program applies to unaffected histories. The R7 line references and witness qualifications apply to the unchanged sources.
* In the sensitivity archive, the two positive builds and 14 altered programs have distinct invocation IDs. I checked each edit against its preimage, changed input map, diff, binding diagnosis and compiler output. Both application theorem actions failed on every altered input. Removing the shared dependency yielded a rejected proof term. The other 13 left named open goals, including route omission, redirection, changed arguments, missing obligations and wrong state effects. No altered program reached verdict or publication.
* The history receipts start from the unchanged Inventory and Echo inputs. Inventory adds `alpha`. Echo adds `alpha` then `zulu`. I matched declarations, typed digests, frozen operations, projections, insertion positions and proof dependencies. All three missing and three substituted predecessor controls were refused. The two final executables have 15 and 228 matched exchanges respectively. Echo's middle stage supplies predecessor evidence only.
* Across the 11 positive builds I joined compiler inputs to generated and runtime files, checked raw program actions, and matched verdict, publication, archived ELF and test-receipt identities. The production Inventory and Echo images match their unchanged sensitivity controls. All 103 paired T02 cases have matching fixture maps, outputs, status and diagnostic bytes. In T04–T09 I matched launches and live images by role. T07 includes a pressure fixture, T08 uses instrumentation, and T09 counts 1,009 exchanges plus two contender records. Echo has 220 matched sample exchanges. Hello's greeting and recorded image agree, with less live-process detail.
* The reversed capture control alters only `instance.json` and the binding reader refuses the order change for `pair`. Its standard fixture records 31 matched exchanges. The long-schema sample reconstructs the exact 10,206-byte document from parts of 4,096, 4,096 and 2,014 bytes. The two schema files and HTTP body match. The 29 member-name records retain the `OBSERVED` classification.
* The MCP archive independently contains 39 consumed checker records, comprising 31 authorization and eight proof requests. The session, challenge, inputs, outputs, final record and checker identity agree. These records are separate from the AG05 consumer matrix.

The evidence relies on authentic acquisitions, faithful digest identities and interning, sound compilation and the approved interpretation of contracts. HTTP behavior, JSON parsing, the Rust caller and generator, external files, process isolation, the kernel and protected CI remain tested or trusted. This check gives no individual T13, T14, Voting or benchmark result.

## Evidence pins

I read the original compressed archives offline against the supplied SHA-256 receipts and checked their full checksum lists. Counts exclude the checksum list itself. I executed no archive contents. Each of the seven R8 archives carries the complete 3,365-file Git inventory with SHA-256 `14522855ce1a4b545feb358f7c7e3782718d0126091d9ec75ef5cb338449d810` in `evidence/proven.sha256`. The five MCP session records and their operator plans separately identify prepared CLI `768416cbae25fec86b40ac67757a7ed895bf9134eebce262c64bdb0a6691ad7a`. The acceptance and controller rows supply the earlier unchanged checker and protocol.

| Subject and run | Files | SHA-256 of archive | SHA-256 of acquisition receipt |
| --- | ---: | --- | --- |
| [acceptance 50557174663](https://github.com/hculap/Proven/actions/runs/50557174663) | 771 | `10f00dd2b1ae6d35e9cd6219d836edd4e8c694f253eae5a3e8d39d6f1cc70c17` | `8e6e06067d8495c91c36c1d91ba116190dd92956d2f38730ec0bff07a4219c00` |
| [controller 50559339909](https://github.com/hculap/Proven/actions/runs/50559339909) | 1684 | `1051bbf3d4cdb9c62598af3aefb51f29b4ab8b07c2bacacbe5d501c48e010270` | `112b408eb6ff0cb3776f1b3c947e46481d9eea3b57f38f730a15a829da85cb0c` |
| [history 50761926618](https://github.com/hculap/Proven/actions/runs/50761926618) | 449 | `af73278a53012a26e06da5fd2aac4bf26288d06b91dbd4e43e365188a2d1ff89` | `ddc87d9211c5574f55aaf03b664d0ba4e718d5ee58dc9bb1a34ba317d434845a` |
| [sensitivity 50761926537](https://github.com/hculap/Proven/actions/runs/50761926537) | 1123 | `7cd1afd8cf16dedc74c144a2f2f0921cfc1f800aa888797b1c6964f06d282c72` | `8f7f901f32ce92f57f1569b7d6fe7a748fa37238ebd05849a860c361fad3bc74` |
| [m3 50761926433](https://github.com/hculap/Proven/actions/runs/50761926433) | 2347 | `7aa8ea280ab52842641fd47b7d80538347dfaeaf24930a3eb57371506bff7385` | `d27b7a4f69b6c7822ebf492f0111a2d09f70344e701ff328453614a0f3255066` |
| [samples 50761926584](https://github.com/hculap/Proven/actions/runs/50761926584) | 200 | `cfd426de5b02c2fa005f58ecba47cde8ae1f83ac01d2a30a89c4bf53d453164b` | `ff689e6779327f073fad3dd7245f3ad00038d2fed5c9863362ae38a7162d045d` |
| [pathorder 50761926393](https://github.com/hculap/Proven/actions/runs/50761926393) | 186 | `0856826c2dadaf2f14b6cdaf24eca425d6e94aae0ad12c688bb2e01b5c0bbd3d` | `4332b3ecf365481320933ede676228fd85719aec46fd0815e76700b705d7dbaf` |
| [membernames 50761926464](https://github.com/hculap/Proven/actions/runs/50761926464) | 165 | `c00ded1ab3a29d649596bdb36a2204ff228fd7901e6138dae0ad4ba54af9bc9a` | `efc3b55cd0f59eac90f19c1110063ebd05e3fc3d66a978f7b2a29f2148c34007` |
| [mcp 50761926451](https://github.com/hculap/Proven/actions/runs/50761926451) | 3021 | `70962e72ad04ffbec234352b434a374d7ac6bfe02a92655be0f77155de36df8f` | `6c70e945cd4fccb9bb8956623b0117e4bb5087a413f5a2fee4ddd08273778fed` |

| Subject | SHA-256 |
| --- | --- |
| Decision.antt | `0d68a20d0043359c059e54ad154ec53539cae07b8f8e145bd51051d8105c516c` |
| Generality.antt | `23631b5cb5ff5a3dd567e9326da3ac2084eb44ab2c7c65bb854a578a0b1d5648` |
| Checker lock | `711fd07cdca7728ef0a4a22dc0e2ade390f0312594322a5cddd950e1a700df78` |
| Checker binding | `1170982cdc6e0d8db52655896fd5e1d144de6f658aa8c07fe70d566b0569eb67` |
| Checker image | `c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d` |
