# Proven PoC 0.1 implementation status

## 22 December 2026 · R10 previews any API, the acceptance of the first PoC is open

The [requirements ledger](REQUIREMENTS-MATRIX.md) carries detailed acceptance criteria and check results. PRD 1.0 at `b2197f319872420d25a995afd0b5db1ecdd0af6f` remains authoritative. See [original hashes](review-inputs.sha256) and [approved additions](addendum-inputs.sha256).

**Native transport selected.** First independently replayed HTTP milestone [gh-50563656222-1](https://github.com/hculap/Proven/actions/runs/50563656222) at `96f33515e2b3b62a873e96b6969ed42939cac7ce`. Gate results and open work are tracked separately in the ledger.

### 24 December 2026, 10:13 UTC

**The SDK builds again. A signed release is not possible yet.** The release [build-inputs-1](https://github.com/proven-api/Proven/releases/tag/build-inputs-1) keeps the two ZIP files that [compiler.lock.json](../toolchain/compiler.lock.json) and [library.lock.json](../toolchain/library.lock.json) pin, byte for byte. GitHub deletes the originals on 26 December. [artifacts.py](../toolchain/artifacts.py) reads the kept files, compares the locks with what GitHub listed for them, and recognises the repository by its GitHub ID instead of its name. The locks did not change. The change is in `3863749c` and `008e1c64`. A review by a second agent found that the first commit compared less than before, and the second one repairs that. [A build of the first version](https://github.com/proven-api/Proven/actions/runs/51548447016) assembled an unsigned SDK in 14.4 minutes. Its inventory differs from that of the last build before R10, [51051329993](https://github.com/proven-api/Proven/actions/runs/51051329993), in two of 101,084 entries, and both of these files name the source revision. [A second build](https://github.com/proven-api/Proven/actions/runs/51551853014) at `008e1c64` took 15.6 minutes, and its inventory differs from that of 51051329993 in the same two files. The inventory does not list the program `bin/proven`. The program differs in all three builds, because the inventory's digest is compiled into it. In the first run every job that tries the finished SDK passed except `installed`. That one stopped at `NEEDS_PURPOSE_REVIEW`, as it did in 51051329993, with as many program launches waiting for that review, 1,331, and the same exported Hello program, SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. The second run ended the same way, with the same number and the same Hello program.

A signed release would stop at its identity checks. The [installer](../release/install.sh) and the [release workflow](../.github/workflows/release.yml) accept only `hculap/Proven` and its former owner. R10 keeps that signature. A trust kit belongs to one release and has its own installer, so the next installer can require the signature of the organisation alone. The update test of the workflow uses one installer for both releases today. It would have to install R10, and offer it again as a downgrade, with the installer of R10. The scripts that review this test would have to accept that installer and the former owner for R10. None of this has been changed yet.

**From 19 March 2027 the import can stop working.** Since 1 October 2026 GitHub [deletes run records after 90 days](https://github.blog/changelog/2026-08-27-actions-retention-will-cover-checks-workflow-runs-and-statuses/), not only their files. The import asks for three runs. Two of them reach that age on 19 March 2027 and the third one a day later. The checker `acceptance-1`, the third file it reads, also expires on 20 March 2027 and has no kept copy in a release yet. Five workflows of the iteration and worker studies stop earlier. Four of them pin the unsigned SDK of run 50927983319, which GitHub deletes on 24 December, and `worker-base.yml` pins `handoff-stage2`, which it deletes on 26 December. Neither is in the release. Links to runs in these documents will stop working in spring as well. This entry replaces the paragraph of 23 December that no SDK can be built.

### 23 December 2026, 21:25 UTC

**No full proof has finished on a Mac.** On two M1 Macs R10 ran in a whole emulated x86-64 machine, Colima with QEMU, and the preview worked on both. On a [hosted M1 Mac](https://github.com/proven-api/Proven/actions/runs/51093680503/job/157772836230) the full proof of Hello and the build ended with `TIMEOUT` after 1473 s and 1643 s, before the proof itself began. An agent that ran the [test for Macs](../toolchain/ordinary/systems/AGENT-macos.md) on an M1 Pro reported that both failed in each of its two runs with Bazel status 134. Its crash dumps show SIGILL and SIGSEGV in Bazel's Java process, each time in a different place. It suspects a fault in how QEMU emulates x86 on ARM, which is not proven. Rosetta failed the processor check there: Linux saw neither AVX nor AVX2, and with `ROSETTA_ADVERTISE_AVX=1` it still lacked `abm`. The results from the M1 Pro rest on that agent's summary. Its full report has not been read yet.

**No new SDK can be built at the moment.** Since the move to `proven-api`, every workflow that fetches the pinned compiler and library, the SDK build included, would stop at its repository check, because `toolchain/artifacts.py` and both lock files still name `hculap/Proven`. GitHub also deletes two of the artifacts that [compiler.lock.json](../toolchain/compiler.lock.json) and [library.lock.json](../toolchain/library.lock.json) pin, `handoff-finish` and `library-1`, on 26 December at 22:46 and 23:23 UTC. An expired artifact is refused as well. The published R10 is not affected. Copies with the pinned digests are kept outside GitHub. Before the next SDK they need a permanent address, and the fetch has to accept the new repository name.

**Most local evidence is gone.** The owner had the disks cleaned on 23 December. The evidence of R8 and R9, except small release files, the reproductions of R7 to R9 and most raw R10 trials under `/mnt/data/projects/Proven` were deleted, and so was most of `out/input`. Older entries here and in the [ledger](REQUIREMENTS-MATRIX.md) still name these paths, and some ask to retain them. Before the deletion GitHub held artifacts for all 267 hosted runs that we found there. 55 of those runs lose a part of theirs between 23 and 26 December, and 33 of them had already lost it when the deletion began. The others start to expire between 19 and 22 March 2027. Raw data of local replays is not on GitHub. Small notes, reviews and logs that were not in the repository are packed in `/mnt/data/projects/Proven/notes-2026-12-23.tar.zst`. What the Rust tests read from `out/input` stays, and so do `r10/commission` and `r10/restoration`, which open notes still cite.

### 22 December 2026, 15:45 UTC

**R10 is public. The first PoC is not accepted.** The owner [ordered this release and allowed it before acceptance](reviews/preview-decision.md). [R10](https://github.com/proven-api/Proven/releases/tag/sdk-v0.1.9-r10) at `b0458655` is a signed candidate. [Its run](https://github.com/proven-api/Proven/actions/runs/51066202770) built it twice with identical results and published it at 13:33 UTC. The run is red all the same: after publication, `installed` and `second` stop at `NEEDS_PURPOSE_REVIEW`, as they did for R9. `proven dev` now shows any declared API after every save, and an installed SDK works on an ordinary Linux machine. A proof still needs approved rules.

[Hosted machines with an ordinary network](https://github.com/proven-api/Proven/actions/runs/51070807549) followed the public guide with the signed SDK, one of them word for word. A save was answered after 0.5 to 0.6 s and a compile error was shown after 0.5 s. The full proof of Hello took 2 to 3 minutes. LAT03 allows 30 s, so it is not met. The machines had a network, so nothing here earns LAT credit. The trial of the preview and the proof also passed in [WSL 2 on a hosted Windows machine](https://github.com/proven-api/Proven/actions/runs/51078414503/job/157716992934), where the full proof took 6 to 7 minutes. An agent that ran the same trial on a Windows 11 PC reported a pass with a full proof after 5.5 minutes, and its proved program has the same hash as on the hosted machines. Another job of the hosted run, a container on an Intel Mac, was stopped before its first preview, so Macs stay unconfirmed. After the move, [a trial from the new address](https://github.com/proven-api/Proven/actions/runs/51093680317) passed with the guide that provenapi.org shows, followed word for word. The registered measurements, T13 and the authorized replication have not run for R10.

The rule that kept `main` at the original documents is lifted. `main` holds the current code, and a commit there says nothing about acceptance. The largest gap for users is the approval of an own API, which takes a second reviewer and an operator with an offline machine.

### 22 December 2026, 07:55 UTC

**FAIL.** The owner [changed the iteration limits](reviews/preview-decision.md). Daily edits get an [unverified preview](POC-PREVIEW-SCOPE.md) in `proven dev`, and the full proof runs behind it with a 30-second limit. The release conditions stay. The remaining work passed from Codex to Claude in the same message. No requirement changed its status and no signed evidence exists for the new measurements.

Next build the preview in the installed CLI, exercise it in a hosted x86 guest with an unsigned CLI, then move the registered limits, the assignment and both report views to the new scope. The worker study aimed at proofs below 10 seconds is not continued before that. Its records stay as they are.

### 22 December 2026, 04:18 UTC

**FAIL.** Newest engineering checks at `5661b71e`. Last replayed Rust sources `20fe554e`. The [matched library](evidence/iteration-worker/COMMISSION.md) at `f4141c99` has a separate restore-only authorization. [Restoration](https://github.com/hculap/Proven/actions/runs/50969437473) at `d5f51e9bc51adf47f07a13aa826abc12ce75e829` is running. Check the original ZIPs, immutable source list, physical products, every one of the 56 restored spawns and the absence of compiler invocations. Two separate readers must agree before the unsigned Program study can be selected. No signed release is authorized by this evidence.

The [latest native studies](evidence/iteration-worker/README.md#fresh-unsplit-control) exclude the split and retain the slower full control. [Admission](https://github.com/hculap/Proven/actions/runs/50967785862) produced all three reviewed ELFs and a proof refusal. Compare intermediate files within the same compiler identity. Continue optimization and use the registered signed measurements for acceptance. R9 remains disqualified, T13 and the authorized replication remain held.

### 22 December 2026, 04:00 UTC

**FAIL.** Latest locally exercised Rust `f4141c99` and independent readers `a2fda6c1` have [tested custody changes](evidence/iteration-worker/COMMISSION.md#executed-library-rejected-custody). Preserve the refusal of 50959062504. Fresh [50965199490](https://github.com/hculap/Proven/actions/runs/50965199490) is executing the library. Require two matching independent readings of authenticated records before launching restoration. Recheck all mutable producer bytes under the same held descriptors at both boundaries before the first Program job.

[Phase 24](https://github.com/hculap/Proven/actions/runs/50961092977) matched all 30 primary comparisons. Its 8.435292131 s compiler edit exceeds the entire LAT01 budget. Retain the timing and finish the independent review. [Phase 25](https://github.com/hculap/Proven/actions/runs/50963257650) is measuring a fresh unseeded run. [Admission](https://github.com/hculap/Proven/actions/runs/50967785862) at `7bc62a01` is testing three independently fixed publication digests and one proof refusal with the projected compiler. All remain unsigned experiments. T13 and the authorized 30-session replication remain held.

### 22 December 2026, 03:23 UTC

**FAIL.** Latest locally checked code `5b06dba9a3d8f6849f15625e779ef9374d04b3c0` passed [paired ledger replay, tests and Clippy](evidence/iteration-worker/COMMISSION.md#one-decode-per-independent-upstream-audit). The independent cold and restoration readers and the restricted unsigned Program observer are present. No new library lock or timing approval has been issued.

[Cold run 50959062504](https://github.com/hculap/Proven/actions/runs/50959062504) is executing Upstream. Authenticate originals and reproduce the offline assessment twice before a separate restore job. [Phase 23](evidence/iteration-worker/link-failure-23.json) stopped at the first verdict with a project mapping refusal. [Phase 24](https://github.com/hculap/Proven/actions/runs/50961092977) is building with argument checks bound to the measured kernel command. Inspect each mapping, current proof, independent products and failed cases. Keep T13, G7, G8 and T14 frozen until a new qualified baseline satisfies all speed gates.

### 22 December 2026, 03:02 UTC

**FAIL.** The [fourth cold experiment](evidence/iteration-worker/COMMISSION.md) lost the GitHub runner. Preserved the original failure annotation and its only artifact. `78166b66` remains the latest local Rust test revision. The original independent archive reader is tracked at `33474275`. All 12 historical refusal controls passed. It needs a separately reviewed configuration for the new workflow.

[Commissioning](https://github.com/hculap/Proven/actions/runs/50959062504) at `d9de71d1` and [the separate SDK link study](https://github.com/hculap/Proven/actions/runs/50951350532) at `c9b563fb` are running. Collect all available evidence, correct any failures and require separate replay before enabling a cache. The Program controller and independent observer are staged locally for the eventual third guest. They confer no authority on either earlier job. No new T13 or G8 trial.

### 22 December 2026, 02:51 UTC

**FAIL.** The [unsigned Program consumer](evidence/iteration-worker/COMMISSION.md) at `78166b66` passed the local unit and lint runs. Process identity controls passed in both profiles. The current CLI can require a second, separately approved cold and restored library before admitting any worker action. No such authority has been granted. No measured trial was issued.

[Cold library](https://github.com/hculap/Proven/actions/runs/50950108387) is still executing Upstream. The [native link study](https://github.com/hculap/Proven/actions/runs/50951350532) has built its isolated timing image and is running. Independently validate each archive. Proceed to restore only after an exact cold replay. Then require an independently reviewed restore and launch a third, separate application run. Keep all signed timings and trial gates closed.

### 22 December 2026, 02:10 UTC

**FAIL.** [Commissioning](evidence/iteration-worker/COMMISSION.md) at `9b1d573b` resolved the project registry mismatch. Its authenticated Graph completed and Upstream failed a sandbox path check. Expanded tree and generation controls now pass locally. The [native interface controls](evidence/iteration-worker/linkage/README.md) at `409c932a` passed five upstream tests and a synthetic suite, independently reviewed. All LAT and trial restrictions remain.

[New cold attempt](https://github.com/hculap/Proven/actions/runs/50950108387) at `e0f536e9` and [native SDK projection](https://github.com/hculap/Proven/actions/runs/50951350532) at `c9b563fb` are running. Preserve and compare both raw archives, reproduce any refusal and qualify an actual restore before enrolling the new Program path. Check worker custody and exact publication across a failed edit and repair, then repeat signed developer timings and coherent qualification before releasing any trial.

### 22 December 2026, 01:48 UTC

**FAIL.** The [first cold launch](evidence/iteration-worker/COMMISSION.md) failed its initial identity check, before any compiler launch. The output of `new` matched the pre-existing SDK revision. Corrected the registry in `9b1d573b` and independently replayed the failure. No grant issued. Local restore-only Rust checks passed at `b26d4a82` with 218 tests and four separate original-archive replays. Historical signed R9 and T13 restrictions remain in force.

Running [cold retry](https://github.com/hculap/Proven/actions/runs/50947738219) and [isolated AnTT interface controls](https://github.com/hculap/Proven/actions/runs/50947314110). Authenticate and replay both archives. Check the cold-only action closure before staging a separate restore-only guest. Compare supplied keys with every independent disk hit, then evaluate the complete changed Program and signed developer workflow. No LAT clock, trial or reproduction credit from either engineering job.

### 22 December 2026, 01:23 UTC

**FAIL.** [Assembly-only experiment](evidence/iteration-worker/COMMISSION.md) at `f5b7af81a7ab0533084a7133f9ce3bca7c7f15d8` passed the worker kit seal, with 4,408 tracked source inputs checked locally against 50941516202. A separate `c9a696c2` change holds sandbox descriptors under a live command to prevent directory ID recycling. On ARM64, 216 Rust tests passed with 48 environment tests skipped, and all-target Clippy passed (dispatch-p14.log, dispatch-clippy-4.log). The phase 22 separate compiler still takes 8.275618640 s per edit, before CLI or HTTP overhead.

Next run the isolated observer with marker `commission-library-01`. It must independently join all 56 upstream spawns to actual products, including the 51 client commands. Archive only a successful cold cache. Restore in another guest before issuing any new upstream lock. The compiler optimization and independent observer are under separate review. No trial or release job is authorized by this assembly.

### 22 December 2026, 00:59 UTC

**FAIL.** New unsigned peer measurements and the failed packaging attempts are recorded in [the ledger](REQUIREMENTS-MATRIX.md). The latest local source checked on ARM64 is `1b921b3f78d07c0dcbc6c8eb1796f3b675e102f6`. The two independent client builds in 50934792607 match. The projected compiler at 50929203742 passed the engineering control at 50935805149. See `r10/ticket/50929203742/source-01/roster` for the newly derived grant proposal, still under independent review. This does not authorize an installed worker or a cached verdict.

The guest now has a restricted Rust path for commissioning the upstream libraries. Next, bind both client builds and that engine to a new offline seal, run its library-only guest, archive the cold spawns, join every compiler receipt, then check a separate restoration before attempting an application or signing. Native predecode experiment 50935217515 is running. The original source and compiler stay pinned. Signed LAT01–04 and a complete qualifying revision are missing. Trials remain on hold.

### 22 December 2026, 00:18 UTC

**FAIL.** R9 still misses LAT01. R7 historical results, voting and both unopened transfers retain their previous scope. There is no signed successor and no trial authorization for an unsigned installation.

Last read-back was SDK adc9bb22 on 50930550406 and 50930557463. Both original receipts matched the independent read. [Exact windows and archive hashes](evidence/iteration-loopback/DRIVER.md) include all misses. The 10i installed result requires purpose review at check/432. Admission observation on that newer 10j SDK is running on 50933176059 and 50933200472, with separate strict and dev clients. Client dffb2c36 passed 204 ordinary Rust tests and clippy. The peer-side fleet adds six passing unit checks in the working tree. These actions have no release credit.

Continue by collecting the separate projected worker build 50929203742, verifying both images, running fresh projected controls and joining current graph actions, process identity, actual spawns, typed inputs and publication. Inspect all four isolated decoder runs 50929084658, 50929089275, 50929110900 and 50929116709. Retain the initial missing hotbridge failures separately. Verify 10j purpose data and identify client cost outside compiler spawns. A new approved SDK must still meet all original gates, both developer budgets and LAT01–04 on the signed installation before either measured transfer.

### 21 December 2026, 23:48 UTC

**FAIL.** Latest native protected base R9 eb28db19 fails LAT01. Keep all transfers on hold. The latest independently replayed unsigned strict and watcher measurements used ace63fad and controllers 3b9ed0b4 and f3221b55. See [verified records and controls](evidence/iteration-loopback/DRIVER.md) and [the ledger](REQUIREMENTS-MATRIX.md). The native census now obtains a complete view before proceeding. Hello edits took 12.648711691 and 16.966922077 s. The separate post-build graph dump failed on refusal and lost arguments. Complete targeted graphs are mandatory.

The Rust CLI at adc9bb22 and observer 467e9605 implement a positively enrolled, unsigned warm binary query. The original CLI still uses JSON by default. Local locked ARM tests passed 200 with 47 external fixture tests excluded. One was run separately on all seven pairs from 50920213675. Clippy was clean. Logs in r10/rust/reports named wire-proto-a2, wire-proto-archive-a2 and wire-lints-a2 have SHA-256 89cdc210bc406c090e9d8929acc2fadc84faba65a318098cc86095900312601b, d4ab888f929de8a0c58bc47e68b9f0966955a89270bb9f3b3271e3db71b1a7b5 and aedde049ef0b518cad59ef2828321de8611b032fe0ca9be35a89ef6b039b23af. The seven observer files passed 66 checks in initial/operator-wire-a1.log ea17de88023285a2afaada71a16f2871fea792ac1d0f12ab32495738c1a7738f. Both original JSON receipts replayed identically with the new observer.

[Worker profiles](evidence/iteration-worker/README.md) at d11f1657 include 50914440214 and 50921062205. Phase 20 offline typecheck of the full facade passed, native/out/rows-compile1/check.log cad89ae05d7b9950339eca2c992527c60d66d80a98f31302c901a142cf8d7371. A direct cargo test of the entire AnTT elaborator test binary first lacked upstream fixtures and was terminated, then terminated twice under memory limits after adding the fixtures. The focused [native unit](../toolchain/worker/rows/test.sh) in the exact generated module passed against the original dependencies. control-1.log 51c33008ece657cb15a4d17e422bd1c5042d64bc55f8ef6a127a3f905006b69f. No full elaborator test result is claimed. Original and scoped meter suites passed unoptimized on ARM. Both failed the original optimized RSS observation what_is_touched_is_seen. The observed-allocation control passed in both. Preserve this distinction and review the separate image before any release.

At the last poll 50919772338, 50923238889, 50925973009 and 50927182786 measured loader changes. 50926626039 rebuilt the original image and the separate scoped worker. 50923936909 ran installation and timing. 50927983319 built the next unsigned CLI. First collect and compare all products and failed traces. Pin build 50927983319 to separate rust-peer-03 and reload-02 observers. Next check the fresh worker's ABI and identity, rerun direct and enrolled paths under complete idle custody, and measure the actual Admission commands. Continue SDK and verifier work until signed LAT and all other gates pass. No trial is eligible.

### 21 December 2026, 23:12 UTC

**FAIL.** Latest engineering controller 52173431. The last signed protected base remains R9 at eb28db19. The unsigned package from 0d078ec5 passed build job 157178096679. The local Rust test log dev-warm-a4.log SHA-256 134d9d35074b460a780d0de27ab669f06ef51fb0b10b52525f59ccbc24ed5ab1 records 195 passed and 46 hosted exclusions. Clippy log dev-warm-a4-clippy.log is 00be0d3ad854e75b6d5188178efdd45785866b6c1c48d38a8b5123ef70f1487e. No unsigned result clears an acceptance gate.

[Driver results and artifact identities](evidence/iteration-loopback/DRIVER.md) include direct action run 50917121022 and two distinct failed runs. Projected worker 50917100452 stopped at the first return to idle. Strict client 50920735670 lost the peer transaction after its second publication action. New client action remains incomplete. The [witness comparison](evidence/iteration-loopback/WITNESS.md) changes the binary and does not meet LAT01. The generator stays unchanged. Seven fresh full graph pairs agreed and the coordinator reproduced the independent result e6706f18. Current production evidence remains full JSON.

Active jobs at the last poll were 50917659498 (unsigned installed and timing), 50921243576 (watcher), 50921995131 (worker boundary), 50914440214 (AnTT detail), 50919772338 (ready batches) and 50921062205 (free span retention). Next retrieve verified ZIPs under r10/{distribution,rehearsals,phases}, audit process ownership races, compare all worker products with clean controls, and qualify the complete installed path. The exact T13 policy and the sole replication remain unissued until signed speed qualification.

### 21 December 2026, 22:36 UTC

**FAIL.** Signed R9 at eb28db19 remains ineligible, the eligibility trial and benchmark transfer remain on hold. The latest local implementation at f6396734 and controller at 4160e4db passed 187 Rust tests with 46 host-specific tests ignored, Clippy, 126 observer and 19 ticket controls. The last [installed Hello run](evidence/iteration-loopback/README.md#history-reader-on-an-installed-sdk) on unsigned 769f88f9 still took 17.403754 s for an edit. [Driver evidence](evidence/iteration-loopback/DRIVER.md) records failed attempts separately from the fresh image comparisons. The [layout study](evidence/iteration-worker/README.md#definition-layout-data) matched its independent primary outputs. No LAT gate has passed.

The active jobs at the last poll were 50907033029 (unsigned install), 50914440214 (AnTT detail) and 50914592451 (alternating witness study). Next verify their raw archives, address the rejected Bazel output tree without admitting links as program artifacts, rerun direct and live ticket commissioning, exercise dev and all strict clients with the Rust peer, and reduce remaining full-proof time. Preserve canonical compiler, test roster and all timing limits. Before any trial require a signed speed-compliant SDK and fresh successful qualification, independent reviews and the exact owner decision. No release or trial authority follows from these probes.

### 21 December 2026, 21:55 UTC

**FAIL.** Last signed SDK eb28db19 fails LAT01 and lacks LAT02–04 measurements. [Independent archive reads](evidence/iteration-loopback/README.md#measured-sdk-file-custody) on unsigned 36de0465 under af9adb1a matched the installed client and all four Hello command outcomes in 50906454302. Edited and repaired proof windows both exceeded 16 seconds. Additional history changes in 0084d049 passed local checks. Installation of a30007a5 stopped pending purpose review. [Compiler observation](evidence/iteration-worker/README.md#reader-layout-and-profiling) on 90c17328 matched fresh builds, while the subsequent profiler failed compilation before execution.

Running at this checkpoint are profiler 50900848219, reader layout 50906071955, install 50901441995, new history reader distribution 50907033029, isolated driver 50906558369 and private Rattle build 50908240245. Check each original artifact and preserve disagreements. Next measure the Rust driver and the independent compiler sections, establish the separate worker's cold dependency identity and retry the installed peer with the history reader. Keep all signed, observer, technical review, trial and clean replay gates. No new agent sessions issued.

### 21 December 2026, 21:23 UTC

**FAIL.** The current signed SDK remains R9 at eb28db19. The latest hosted Rust engineering client on a30007a53a1bb7b4430ced5825f6213518ef7db2 and controller 2cd1c4522c92f5370afa245bf23267323827871f completed [50898946730](evidence/iteration-loopback/README.md#installed-rust-peer-measurements). Its private and published bytes matched the measured spawns. The edit, refusal and repair each missed even ten seconds on Hello. No domain, reload or release credit. The next local change 87e14b1c passed 178 ARM tests and Clippy, with 46 ignored tests. The receipt for [50886952420](evidence/iteration-purpose/REVIEW.md) remains unreviewed despite a consistent launch attribution.

[Compiler work](evidence/iteration-worker/README.md) reproduced the independent phase 10 six-archive review and phase 11 matched both theorem products. No compiler under study is approved for deployment. On the first attempt at profiling 69 calls, the local Rust compiler rejected a hook inside an Opens pattern at checking.rs line 5201 (r10/native/out/meter-compile1/check.log, SHA-256 3663b7b2b264c8ada630aa92eeff2319830864c103ef383e3df61cebdc51e6c8). Keep 50899890964 as a separate probe. Revision 80989877 selects the function body after all parameter parentheses. The same pinned offline check passed in fixed.log (be54f243bff9924584c8f7c6c2b950d7b3267279b39428ff26a08195ea6cd433), and six Rattle interface and body generation steps passed.

Running jobs at this checkpoint include the SDK 50894959165 install and timing, immutable syntax 50896884056, call measurements 50899890964 and 50900848219, and unsigned SDK 50901441995. Collect original bundles by digest. Pin the next installed experiment only after verifying its new receipt. Compare the hot client windows, implement and challenge the authenticated action driver and improve native proof costs. Keep T13, Voting and the one benchmark replication unissued until the first eligible signed release and independent reviews. No T14 credit.

### 21 December 2026, 20:48 UTC

**FAIL.** The performance amendment applies to every candidate. Keep T13, Voting and the single extra 30-session replication on hold. R9 remains disqualified. No owner approval is inferred from experimental compiler or operator changes.

The [sealed unsigned four-view run](evidence/iteration-loopback/README.md#sealed-installation-and-four-actual-views) preserved the correct publications, freshly rejected the broken proof and exceeded the endpoint budget in all three views before HTTP. At `52f13a007ec652c174cc8e014592fe7aa18ae0f4` the local Rust audit re-read the real logs, with separate unit transport fixtures. See the [build and audit commands](evidence/iteration-loopback/README.md#native-peer-integration). This code requires separate native process qualification. The [seven direct compiler observations](evidence/iteration-worker/README.md) include all three failures. See the linked ZIP hashes, independent review and reproduction command in that record.

Active runs on the authorized public runners are [50894959165](https://github.com/hculap/Proven/actions/runs/50894959165) for the unsigned SDK at `a30007a53a1bb7b4430ced5825f6213518ef7db2`, [50886952420](https://github.com/hculap/Proven/actions/runs/50886952420) for the previous install observer, and [50885971041](https://github.com/hculap/Proven/actions/runs/50885971041) and [50890801892](https://github.com/hculap/Proven/actions/runs/50890801892) for separate full compiler rebuilds. Preserve all artifacts on the R10 volume. Next compare all six primary outputs against the separate fresh producer on each input, assess the immutable-source loading costs, and run the new native peer through the actual public command and negative controls. Review every pending observer event independently before issuing any new release. Prior protected base and SDK results remain historical.

### 21 December 2026, 20:13 UTC

**FAIL.** The independent [admission review](evidence/iteration-domain/independent/REVIEW.md) and local replay match. The [updated unsigned watcher](evidence/iteration-resident/updated.json) correctly attributed both holes but exceeded all six warm ceilings. The [complete four-view peer experiment](evidence/iteration-loopback/README.md) at 8c427a90 observed one accepted edit, a rejected proof and a verified repair after the initial publication. No service or release credit was measured. Two Rust replay tests passed on those unmodified inputs under /mnt/data/projects/Proven/r10/rehearsals/50887364389, log rust/reports/rt-origin-02.log under the R10 root. Rust integration and independent enforcement are still active work.

Keep the old compiler and checkout intact. Inspect the remaining worker jobs [50883269017](https://github.com/hculap/Proven/actions/runs/50883269017) and [50885971041](https://github.com/hculap/Proven/actions/runs/50885971041), then compare every product to its own fresh controls. The earlier sessions differ on both theorem digests and are ineligible. Collect installed and timing receipts for [50879897637](https://github.com/hculap/Proven/actions/runs/50879897637). Authenticate and commission the new sealed CLI from [50886952420](https://github.com/hculap/Proven/actions/runs/50886952420) separately. Local regression logs are rust/reports/lease-{test,lint}-01.log and initial/lease-{it01,purpose-01,rehearse-01}.log. Release qualification, fresh policy review, all held trials, signed timings and clean replay remain open. No new release has been granted.

### 21 December 2026, 19:34 UTC

**FAIL.** Historical signed R9 and T01–T12 scope are unchanged. The admission controls at [32dc8f8](https://github.com/hculap/Proven/actions/runs/50876099392) all passed after the per-case cache-path binding was corrected. Raw checkout replay under `/mnt/data/projects/Proven/r10/domain/50876099392/read-only-replay` matches all [45 invocation identities](evidence/iteration-domain/REFUSALS.md). The earlier failure stays recorded. Independent sensitivity review is pending.

[The unsigned watcher](evidence/iteration-resident/README.md) missed every completed warm window. Both readers now handle the specific AnTT scheduling notice that interrupted the endpoint exercise. The ARM regression logs in `/mnt/data/projects/Proven/r10` are `rust/reports/wait-{note-03,full-01,lint-01}.log` and `initial/{waitobserver-01,admit-reject-03,loopback-01}.log`. The two exact recorded Rust rejections passed in a read-only guest. The full Rust run passed 151 tests with 41 external cases excluded. Clippy passed. Those are reader checks and local regressions. The recorded SDK failures remain open.

Retrieve [build 50879897637](https://github.com/hculap/Proven/actions/runs/50879897637), pin the new unsigned receipt in the observer, then run both fresh watcher sessions. Acquire [loopback commissioning](https://github.com/hculap/Proven/actions/runs/50881013770) at 8b38722d31a8611ec848f71f22e86daf9621d330, [lower slice](https://github.com/hculap/Proven/actions/runs/50874423504), [bounded processes](https://github.com/hculap/Proven/actions/runs/50876579650) and [decoder](https://github.com/hculap/Proven/actions/runs/50878379683). Compare all six primary outputs to independent builds and inspect stop and repair behavior. Retain the untouched upstream and original compiler. Select no trusted alternative without an independent review. The hold on T13 and the extra 30 sessions remains active.

### 21 December 2026, 18:57 UTC

**FAIL.** New unsigned build [50872113723](https://github.com/hculap/Proven/actions/runs/50872113723) at 12b6335d7331775f4ab22aeffd2e98461e801b5b produced the [experimental watcher](../tools/proven/src/integrity/resident.rs). The authenticated distribution receipt has SHA-256 976870fc1ec07444ee81b9bf445a9f8966b6285e45db196cbd568bf79b1b78b0. The independent static review in `/mnt/data/projects/Proven/r10/immut/review2` covers the Rust implementation and earlier controller draft only. Controller 22865b93cfcd8581a2d5f2508bd8713dd71df8f7 now checks the selected profile before invoking the CLI and independently replays capacity limits. [Hosted endpoint and domain rehearsal](https://github.com/hculap/Proven/actions/runs/50874850794) is running. Offline logs in `/mnt/data/projects/Proven/r10/initial` include appliance-it02.log and appliance-full01.log. The earlier rehearsal reader needs the historical checkout as [documented](evidence/iteration-preflight/README.md).

Retrieve [admission refusals](https://github.com/hculap/Proven/actions/runs/50872227918), [reader study](https://github.com/hculap/Proven/actions/runs/50870803290), [CPU study](https://github.com/hculap/Proven/actions/runs/50871517483) and [linked typing study](https://github.com/hculap/Proven/actions/runs/50874423504). Compare fresh full executions to the same-revision independent controls, including refused edits. The previous prefix attempt [failed in the lower check](https://github.com/hculap/Proven/actions/runs/50863707737). Global typing dependencies stay in the full program. Keep separate worker implementation and trust review open. All trials remain held.

### 21 December 2026, 18:45 UTC

**FAIL.** The [unsigned rehearsal](evidence/iteration-preflight/README.md) at 72cf8a3ed4d2fc702add735df1f726dbbd1c8357 missed every warm window. Both replay programs reproduced all six observer reports exactly. See the [complete timings, run IDs and file digests](evidence/iteration-preflight/observations.json). The separate installed driver returned 6 pending purpose review, with the underlying exercise and collector returning 0. Review of the signed R9 observation cannot clear a different capture. Keep both new trials on hold, including the sole benchmark replication.

The last signed subject is eb28db19e760a4a5729c2cd87b154959b521aa1c. The new SDK supervisor at 12b6335d7331775f4ab22aeffd2e98461e801b5b passed offline ARM Rust tests and warning-denied Clippy. Whole-repository formatting reported an existing line wrap in action/binding/declaration.rs. Formatting of all files changed by the supervisor passed. No product timing has yet used this profile. A whole SDK inventory is still required on ordinary installations. Full native proof and publication remain mandatory for all edits.

Retain the complete study inputs under `/mnt/data/projects/Proven/r10`. The timing image in phases/50862851183 reproduced cold controls. The additional lower step in phases/50863707737 failed during baseline generation. Keep that failure, including the user rejection for Rattle-alloc-crate-typing. The adapter in probe/9 is measurement-only. No diagnostic, earlier verdict or modified tool may authorize a new executable.

Active hosted runs are [50870803290](https://github.com/hculap/Proven/actions/runs/50870803290) for immutable reads, [50871517483](https://github.com/hculap/Proven/actions/runs/50871517483) for a separate v3 image, [50872113723](https://github.com/hculap/Proven/actions/runs/50872113723) for the unsigned SDK and [50872227918](https://github.com/hculap/Proven/actions/runs/50872227918) for three sets of native admission sensitivity controls at 8ca2725ce9e477f25610b033e608939c4b1257b2. Verify each transfer and review independently. Next, bind the optional supervisor to a real protected installation, diagnose the failed lower experiment, measure the remaining per-edit work and repeat all affected controls. The signed release, trials and clean replay still need their own evidence.

### 21 December 2026, 18:10 UTC

**Acceptance still fails.** R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c remains the last signed subject, ineligible for the new gates. The [observer](evidence/iteration-observer/REVIEW.md) and [two corrected readers](evidence/iteration-observer/readers/FINDINGS.md) have offline coverage through 3fdaedd6f20bd7ff7c0bf5450be8f4537b9eba9c. The latter revision rejects contradictory installations, inputs, dependencies and responses. The complete [offline run](evidence/iteration-observer/readers/iteration-suites-03.log) passed. This includes no signed LAT observations.

The projected timers in 50860031960 and 50861762930 failed to compile after exact pristine reproduction. Both logs identify E0433. The corrected copy passed an isolated type check. The first host experiment 50861891969 timed out while rebuilding the standard library. Keep the failed receipts in `/mnt/data/projects/Proven/r10`. No unsigned run contributes to release eligibility.

In progress at 5e41ac57f1d472bff463d8d4445f3229e0bccfc5 are [initial unsigned package](https://github.com/hculap/Proven/actions/runs/50858962143), [five guest rehearsals](https://github.com/hculap/Proven/actions/runs/50865367514), [corrected timers](https://github.com/hculap/Proven/actions/runs/50862851183), [separate standard slices](https://github.com/hculap/Proven/actions/runs/50863707737), [fresh index](https://github.com/hculap/Proven/actions/runs/50864639562) and [tmpfs sandbox](https://github.com/hculap/Proven/actions/runs/50865803110). Check each job, verify receipt digests and compare to real cold products before choosing the warm path. Exercise separate admission negatives. Keep the original compiler and fully verified fallback. The host still needs a reviewed private session, pinned worker and fresh measurements. T13 and the replication remain unissued.

### 21 December 2026, 17:48 UTC

**FAIL remains the release decision.** The signed R9 qualification and [its independent review](evidence/qualification-r9/REVIEW.md) apply to the historical scope. The native [admission study](evidence/iteration-domain/REVIEW.md) has passed all three typed builds at a2ed0e123604788828d994ea78ed4d950971d9b1. Last integrated revision ebc115f2e4d6bb8894f8a21898f8c96d27625cbd adds offline-tested T12 retention, still awaiting a protected run. No trial has been released.

The first profile at 9cbb5b9 showed that proof checking dominated compiler startup. Direct reuse of native AnTT declarations at 72cf8a3 still missed the entire LAT01 budget. Retain the checked products and rejected goal under `/mnt/data/projects/Proven/r10/{phases,probe}`. The [iteration limits](POC-ITERATION-SCOPE.md) apply to the full commands, including publication and real response.

Engineering jobs at this checkpoint cover [unsigned packaging](https://github.com/hculap/Proven/actions/runs/50858962143), [internal timing](https://github.com/hculap/Proven/actions/runs/50860031960), [record retention](https://github.com/hculap/Proven/actions/runs/50861762930) and [Bazel overhead](https://github.com/hculap/Proven/actions/runs/50861891969). Collect and verify their receipts. Test a separate authenticated lower proof step and measure unchanged-host overhead. Complete independent review of the signed observer and both report views before integrating the fast path. Rebuild, sign and repeat all affected gates. Keep both trial transfers on hold until the new gates pass.

### 21 December 2026, 17:18 UTC

Owner approval and independent verification of the business rule for the latency exercise are recorded at [intent](reviews/iteration-intent.md) and [technical assessment](evidence/iteration-study-r9/INTENT.md). The three generated OpenAPI documents match the independent reference digest 27a247d5900c9e0fc77be512ffde317eba7ff0afada431b6a921445b3675bfad. Native proof runs for these fixtures are pending. Historical R9 remains ineligible.

All three [cost observations](evidence/iteration-study-r9/REVIEW.md) were independently reproduced. Even the shortest paired Hello proof and verdict exceeds the whole LAT01 ceiling. The [self-build](https://github.com/hculap/Proven/actions/runs/50854355563) at d5dadfbb71593b5e9b9f07364feb2c52d3388dab reproduced the pristine pinned compiler. These engineering jobs have concluded. No release or trial jobs are active. Preserved evidence under the operator's r10/probe and r10/kernel directories.

Next measure phases in a separately identified build on a clean runner, review the authority boundary for any resident process, run each admission proof, and verify both LAT receipt readers and release views. Retain the missing transient checker records identified in T12 for the successor. Historical R9 PR evidence and the fresh worker each need separate review. Keep T13 and the single AG06 replication on hold.

### 21 December 2026, 16:45 UTC

**R9 fails LAT01.** The owner made [LAT01–04](POC-ITERATION-SCOPE.md) immediately mandatory. The [R9 reload replay](evidence/developer-r9/dev/replay.json) for eb28db19e760a4a5729c2cd87b154959b521aa1c already exceeds the first ceiling in the generation phase alone. The amended ledger lists 63 verified, 52 implemented but unverified, 11 blocked and 5 pending rows in the expanded profile. Native P0 remains 39 verified out of 83. The [transfer](../toolchain/developer/transfer.json) remains on hold. Preserve the old attempts and the signed candidate. No R9 study or release.

[Engineering run 50849092909](https://github.com/hculap/Proven/actions/runs/50849092909) at f0d512f5d4d4d471115ff8de566b35d21d6646f5 measures isolated compiler actions with empty fresh AnTT step caches. No acceptance or study credit. [Protected R9 primary](https://github.com/hculap/Proven/actions/runs/50800418236) still running for its original scope. Next authenticate both results, investigate the production theorem and verdict costs, bind strict edit measurements and independent review to the assignment and release controllers and qualify a new signed candidate. The business timing fixture requires prior intent review.

### 21 December 2026, 16:30 UTC

R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c has independent checks of [A01–A06 disclosures](evidence/trust-r9/REVIEW.md) and [AIV01–AIV06](evidence/aiv-r9/REVIEW.md). Their premises include the external operator, compiler, host isolation and faithfulness of observations. The live byte protocol remains tested. The native ledger has 39 verified rows out of 83. The expanded ledger has 63 verified out of 127. No AG05, G8 or final release decision follows from these records.

The protected primary 50800418236 continues on job 156773091581. The [study permit](../toolchain/developer/transfer.json) remains on hold. Authenticate the protected primary before issuing any new check on the same source. The offline review reads a frozen copy of the pre-existing report checker at 6623c8052fdf0f1a947bcb252dc5a8f9b33cbefb after the supplemental R9 check was added. The additional reader remains required on real release evidence.

### 21 December 2026, 16:26 UTC

[Direct CLI checks](evidence/cli-findings-r9/REVIEW.md) identify all five post-preflight cases and both empty change directories needed for an independent T11 replay. Corrected the earlier account of 51 first-stage refusals. Fifty failed at preflight, one at the strict report, and four produced in-run failures. F10 and B16 have independent observations. Protected CI is still a separate decision. Current expanded counts are 51 verified, 64 implemented but unverified, 10 blocked and 2 pending.

The [extension observer](../toolchain/trials/extension/README.md) at the signed R9 revision and the [disposable operator observer](../toolchain/release_controls/README.md) at 6c9e531871d64ee1caecf25cdfeffccbf330c0dc passed offline controls. The separate operator build receipt 2115be70731fbe3c97d428bd6dc665d7175c9129b74c59806f84e2b22bfb3c02 matched under the immutable operator and its observer. The adjudication history is still on 764fa8b90fdafd79491af6248460a7815f118bbd. No measured trial, new check on the primary subject or disposable release run started. Continue with authentication and the CI observer when [50800418236](https://github.com/hculap/Proven/actions/runs/50800418236) completes.

### 21 December 2026, 16:09 UTC

R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c passed the G2 base behavior audit and the [AG01–04 comparison](evidence/agent-r9/REVIEW.md). The [prepared](evidence/controls-r9/README.md) and [signed developer](evidence/controls-r9/developer/README.md) checker controls each have a second acquisition and independent verification. The supplementary [release reader](../tests/release_views/README.md) passed 35 offline cases on the validation environment. A real release report comparison remains outstanding. The expanded ledger has 49 verified, 66 implemented but unverified, 10 blocked and 2 pending entries. A complete acceptance verdict remains unavailable.

The protected [Inventory job](https://github.com/hculap/Proven/actions/runs/50800418236) is still running. After success, capture the immutable check and the original evidence, submit the CI observer before any further check on this revision and request an independent review. Complete the second clean build. Keep the study queue on hold until the review and developer permit are joined. The owner transfer applies to a qualifying candidate only. A new exact T13 policy and all three approvals remain necessary.

### 21 December 2026, 15:27 UTC

R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c has [independent G7 theorem and execution checks](evidence/generality-r9/REVIEW.md) with a new [parser observation](evidence/generality-r9/limits.md). The four reusable U statements, author interface and separate wire profile have evidence. The overall binding and G7 experiment remain open until the new application and relevant extension joins. The [ledger](REQUIREMENTS-MATRIX.md) lookup also checks the two developer input hashes. Expanded profile currently has 47 verified, 68 implemented but unverified, 10 blocked and 2 pending rows.

[Additional developer fault controls](../toolchain/developer/faults/README.md) at 2e50791d26dc1e698856b4d02d8ebf4393ca6dcd are running on 50829653815. The primary 50800418236 and whole-group supplemental 50815967676 are also active. Obtain authenticated results and independent reviews. Capture the primary and its external observer before another T14 dispatch. The signed speed and qualification findings remain separate. Only a passing, reviewed base can be used to admit model-free calibration, pilot controls and the T13 policy freeze. Keep the owner approval and both independent votes specific to that policy. No transferred sessions have started.

### 21 December 2026, 15:00 UTC

[R9 diagnostics](evidence/cli-r9/REVIEW.md) and [the two signed starter examples](observations/ag03-50803165632/README.md) verified against eb28db19e760a4a5729c2cd87b154959b521aa1c. Receipt set at 2a0f68cc8e5ac72d0f2c6bab3c6cb9999edcbec9. T12, F13, AG03 and AG04 closed. Independent [proof reviews](evidence/controls-r9/independent.md) confirm the conditional AIV interpretation. R9 enrollment is still held. [Voting](trials/r9-voting/reviews.json) and [benchmark](trials/r9-benchmark/reviews.json) scope reviews at 258d9559f312e2ed39a97917e2dbfee3f28bfab1 issued no grants. No new participant has started.

Running protected base 50800418236 and whole-group modern late controls 50815967676. After the base succeeds, capture it before any reproduction dispatch and launch the independent external status observer. Recheck both the primary verdict and signed developer eligibility before opening model-free setup. T13 still needs its separate freeze, exact owner approval and two technical votes. The prior 50800249825 incomplete fault group remains rejected. Supplemental developer checker controls are being implemented, including first-start artifact reuse. No release decision has been made.

### 21 December 2026, 14:20 UTC

[Developer acceptance](DEVELOPER-ACCEPTANCE.md) independently verified for eb28db19e760a4a5729c2cd87b154959b521aa1c. Signed observation 3f808b018aa7b7d88e29965a7ee8eb453695990dadd298f92abfa08146842256, reviewer a72f07756598964117ad0c1d4e0b0f2a6c5d41beddab34b6e06165b81b81b650, eligibility a7bc4bc3af3ce1e34ae0ebb3df35ed2d90dbab076c05f2d5071a536c7a412341. The original R8 refusal stands. R9 is the first candidate eligible under the new speed condition. [The additional public operator](reviews/r9-public-preflight.md) at 4d27251 passed 55 local checks. The final control log (SHA-256 8f2cf50c8b9de2e2a144d458b562cad19a664886de407ac68868831e883d913d) covers the four adjudication test files, tests/trials/test_registration.py and test_enrollment.py, and toolchain/developer/qualification_tests.py.

R9 measurements in progress include 50800418236 protected base, 50800249727 standalone CLI and 50815967676 modern late AG05. The original matrix 50800249825 rejected exactly one incomplete group. Retain the protected result and observer before issuing T14. After the baseline independently passes, bind its subject in the external decision. Only then can the model-free trial setup begin. Two technical reviewers are inspecting the G7 and G8 materials. T13 remains a separate single attempt subject to owner approval of its exact policy. No transferred participant has started and there is no release approval.

### 21 December 2026, 14:08 UTC

Signed SDK01–06 and SI04–05 verified at eb28db19e760a4a5729c2cd87b154959b521aa1c. [Final qualification](evidence/sdk-r9/README.md) run 50816927275, worker 156829242499, operator index 330b306f2ebbd1e2e4ee559a36135d518f8b24b2748e209c28fd642b94058f3d. Both the independent SDK reader and coordinator verified the same 155 export records and the nine comparison fields. The original process-review stops are retained. The four installed developer suites were re-expanded and joined to the signed measurements. Their [separate decision](DEVELOPER-ACCEPTANCE.md) awaits independent review. Public operator f09e329 adds a pre-submission condition. Strengthen direct-ticket reconstruction after the independent review.

AG05 [installed controls](evidence/controls-r9/installed.md) independently verified. [Failed observation and evidence](evidence/controls-r9/incident/README.md) reacquired twice. Await the remaining original legacy and fresh modern late groups, 50800249825 and 50815967676. CLI 50800249727 and protected qualification 50800418236 still running. Continue the external observer then second T14 submission after preserving the original check. G7 and G8 materials staged for review only, no registration or participant start. No trial permit. No release.

### 21 December 2026, 13:55 UTC

R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c remains in verification. Primary 50800418236 and standalone 50800249727 are running. Both signed installations of 50803165632 correctly stopped for purpose review. The inventory controller 5c4b6de5ff0ce709261b56d9c8dcbf2f5e4122ec is rechecking both in [50815523311](https://github.com/hculap/Proven/actions/runs/50815523311). Complete the independent process review, sign off the exact inventory if supported, requalify and join the signed observations to the four developer suites. Independent warm maximum 4.144760100 seconds across 16 windows. No admission has been issued.

AG05 installed 50807461579 captured 32 calls. In [50800249825](https://github.com/hculap/Proven/actions/runs/50800249825/job/156772335268) the modern late group failed. The expected second proof result loss did not occur. Two separate readers found all four new responses intact and consumed in call 006. Preserve that failure. A new complete modern late group [50815967676](https://github.com/hculap/Proven/actions/runs/50815967676) uses the identical 274-path product b90cc52c046c3e66b072a05872a74b13501cac3f2595f541b7ad245d36fe543a with the same observer. Check the original remaining groups and compare the entire product before accepting any supplemental result. Save the primary protected result and the CI observer before the T14 second submission.

### 21 December 2026, 13:28 UTC

[Installed R9 workers](DEVELOPER-ACCEPTANCE.md) have four successful hosted conclusions on 50807289345. All captures re-expanded and matched the independent guest audit. The isolated exercise log digest is 4c532672a9db1f82e564296d0a24304fd0f64345fd3b01f3461f6920f61a916f. The original signed [SI05 observation](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409498) has four short intervals inside five seconds. The release qualification is still open. Keep the four workflow windows of interest distinct from SI05. The maximum over all 16 developer windows was 4.145 s. A full automatic reload still took minutes.

[Base examples, wire and native observations](evidence/intent-r9/README.md) and [MCP transcripts](evidence/mcp-r9/README.md) are recorded at 22cac2a. Local enrollment and SDK receipt tests at 24d3f33 returned 64 passes and two environment-specific skips, log SHA-256 6a3e211e0a53ef694977f6639f172e0d964ed32042f5f5f107e18273097d2196. The [queue procedure](../toolchain/trials/TRANSFER.md) binds the entire chart on the protected branch before issuing any cells. The operator validates distinct authority decisions, original replay inputs, the canonical pilot review, contiguous slices and all subsequent slot hashes. T13 and benchmark admission remain on hold.

Next collect both signed installations, standalone and replay results, qualify the process inventory and independently replay developer eligibility. The protected positive and separate CLI, decision and installed controls require final capture. Authenticate the primary live subject and observer before issuing a second clean T14 check. No candidate has release approval.

### 21 December 2026, 13:08 UTC

R9 is the signed prerelease [sdk-v0.1.8-r9](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.8-r9), commit eb28db19e760a4a5729c2cd87b154959b521aa1c. Both builds in [50803165632](https://github.com/hculap/Proven/actions/runs/50803165632) matched the manifest 2295dc8998733469ccd51adbff60fd544cd8c77a54d90f2c590d737b4c4831fb and archive c742c157326322feeba40c7d707621c3ee34ecb0e62e9e06f94b39a3b06f5a6e. The detached offline Sigstore check and source census succeeded. Signed descriptor SHA-256 6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3. These identify inputs to the remaining tests.

The [four installed suites](https://github.com/hculap/Proven/actions/runs/50807289345) are running with ticket 0964981ba35e641a3366f24af8acc3cacbad2a7b351cd6503f63f07e00c57696 at 38c848f71af841f77ffb909f02790b93fa75224a. [AG05 installed checks](https://github.com/hculap/Proven/actions/runs/50807461579) started at cc59191a8c54b886d42a7e4cac1c47283d1dc519. Signed installation and SI05 observers, the protected base, standalone CLI and decision captures remain open. R9 M3, MCP and sensitivity receipts arrived. Reconcile signed observations, run the independent developer replays and validate the clean base before any participation. The reviewed operator must also lift the hold in toolchain/developer/transfer.json. At 1153c75, the admission check explicitly refused participation. No R9 T13 or G8 participant is enrolled. R7 outcomes and R7B registration are preserved.

### 21 December 2026, 12:40 UTC

R9 at eb28db19e760a4a5729c2cd87b154959b521aa1c has a clean manifest of 3,545 files, SHA-256 c6187321048f0ab6b07609075fe800ac17dba5cab8bf30267a385369405f81db. The [protected worker](https://github.com/hculap/Proven/actions/runs/50800418236) started from 940cc74. Its [detached adverse subject](https://github.com/hculap/Proven/actions/runs/50800542804) failed in the importer as required. Capture selectors at b6687be. The pending observer commit eb6f3b4 must wait for the real terminal status. [R8 proof and protocol review](evidence/qualification-r8/REVIEW.md) and [R8 decision replay](evidence/controls-r8/ci/REVIEW.md) close the historical observations only. See [R9 development commands](sdk/DEVELOPMENT.md).

The original R9 assignments have completed samples, state histories, path ordering and member names. Reviewed prepared observations are pending. Distribution job 156772252892 assembled the unsigned R9 candidate. Independent technical review precedes the tag. CLI, M3, MCP, sensitivity, the decision matrix and unsigned installer observations require separate acquisition. Next pin both signed lanes, signed SDK and four installed suites, then independently qualify every developer condition before any transferred work. No R9 study or release decision.

### 21 December 2026, 12:24 UTC

R8 protected [base](https://github.com/hculap/Proven/actions/runs/50762063801) at 7dde374 passed qualification with p-479955830d080eb998c46611c52d5a56. The [standalone CLI findings](evidence/cli-r8/README.md) include all refusal checks. The [observer](https://github.com/hculap/Proven/actions/runs/50799341612) and independent review cover that history only. R8 remains ineligible.

The [developer ledger](DEVELOPER-ACCEPTANCE.md) now records all eight engineering runs. Both final diagnostics pilots came in under five seconds for each warm interval. The independently reviewed [SI03 comparison](reviews/r9-si03/REVIEW.md) is available. The host at fb71ec6 passed the locked ARM unit tests and Clippy. The signed reader through cede6f6 adds a complete private receipt roster and the installation and worker joins. The last qualified inventory binary is 315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d. Next pin a clean 0.1.8 candidate, run all original and installed checks, verify the two build lanes and the live signed developer captures. T13 and the replication remain unissued until independent qualification. No release decision.

### 21 December 2026, 11:38 UTC

[Signed R8 Voting](evidence/voting-r8/README.md) independently reviewed in both assessments. [Four preliminary workflow results](DEVELOPER-ACCEPTANCE.md#first-four-disposable-pilots) retained including two failures. At 2df30c1 the corrected parser and private upstream index passed local ARM checks. No verified signed successor. Follow [checks 50792167983](https://github.com/hculap/Proven/actions/runs/50792167983) and [background 50792181339](https://github.com/hculap/Proven/actions/runs/50792181339). Authenticate both attempts and independently inspect real cache, job and timing data. Finish the SI03 chain for the new host from paired exports at 3569861. Preserve [R8 protected CI](https://github.com/hculap/Proven/actions/runs/50762063801) and [CLI](https://github.com/hculap/Proven/actions/runs/50761926535) results as history. Release and both transferred trials remain on hold.

### 21 December 2026, 11:06 UTC

[Implementation 42de098 and pilot e7eaad6](DEVELOPER-ACCEPTANCE.md) reached native host integration. Offline tests and Clippy passed. [Pilot 50786531189](https://github.com/hculap/Proven/actions/runs/50786531189) exercises the installed CLI and MCP on a disposable projection. Record its first failures, verify actual dependency and cache attribution, time all edits, run the other suites and qualify the signed candidate separately.

[R8 prepared checker controls](evidence/controls-r8/README.md) reacquired and verified. R8 [voting replay](https://github.com/hculap/Proven/actions/runs/50779177338) matched the measured submission. Historical R8 CLI and protected base workers remain in progress. The [hold and single transfer](reviews/developer-decision.md) still apply.

### 21 December 2026, 10:49 UTC

**Release blocked.** The owner added the [developer workflow](DEVELOPER-ACCEPTANCE.md) and [transferred the two unstarted trials](reviews/developer-decision.md). R8 at 7dde374 fails all four warm intervals in the supplied test. Keep its SI05 observations. The signed SDK qualification at 8cc0432 covers the prior distribution criteria only. R8 T13 and benchmark admission stopped before dispatch. The T13 issuer remains closed against previous attempts.

R8 [CLI](https://github.com/hculap/Proven/actions/runs/50761926535), [protected base](https://github.com/hculap/Proven/actions/runs/50762063801) and [voting replay](https://github.com/hculap/Proven/actions/runs/50779177338) remain active for historical evidence. Integrate the installed watcher, direct pinned AnTT development launches with private state, background lifecycle and strict rebuilds. Measure the installed candidate, independently review warm and strict results, then requalify the first compliant candidate before any reassignment.

### 21 December 2026, 10:27 UTC

**R8 distribution verified.** [SDK01–06 and SI04–05](evidence/sdk-r8/REVIEW.md) passed for 7dde37421827058d57ae24aa291c838d573a4dab after a [separate comparison](https://github.com/hculap/Proven/actions/runs/50778633733) of all reviewed records. The two original installation jobs retain failure status. [R8 Voting](https://github.com/hculap/Proven/actions/runs/50779177338) has two independent, limited scope reviews for plan fe6456d7e60b95cf77d92f2b59f0ebf44eb80655f7c6a6f73088c23e75c72f69. The primary assessor started. Require its clean replay and separate evidence review.

**Owner decisions received.** [R8 may have a separate T13 policy review and the single transferred G8 replication](reviews/r8-studies.md). Do not dispatch R7B. Preserve [all prior history](trials/r8-admission-history.json). Require fresh R8 benchmark reviews and pilots, then freeze all 30 sessions before any starts. T13 remains blocked pending the protected baseline, a new policy, two independent reviewers and owner approval of that exact policy. R7 remains failed.

The prepared checker replay at 8f46e39d7898b16734acd41f40411756f55ac68a8f1a25e1dbe4b2f8d78000a5 matched all 12 groups. Independently reacquire it and compare with the verifier. [CLI](https://github.com/hculap/Proven/actions/runs/50761926535) and [protected review](https://github.com/hculap/Proven/actions/runs/50762063801) remain in progress. Authenticate the protected observer before the second clean check.

### 21 December 2026, 10:18 UTC

**R8 is under review.** On source 7dde37421827058d57ae24aa291c838d573a4dab the [installed checker controls](evidence/controls-r8/installed.md) passed, including separate acquisition and offline replay. Original signed [installation jobs](https://github.com/hculap/Proven/actions/runs/50764891098) both ended in failure after successful exercise. Each left 1,329 process observations requiring review. The [inventory cross-check](https://github.com/hculap/Proven/actions/runs/50777033832) succeeded with digest 6cb0039051b21eff2420fe3ef33447713c85044b807296399cb740602b716349. The technical decisions and my operator replay cover all those events. The [qualification worker](https://github.com/hculap/Proven/actions/runs/50778633733/job/156699019497) must authenticate them against fresh downloads. Keep both original failures.

Voting [worker 156677352174](https://github.com/hculap/Proven/actions/runs/50772151871/job/156677352174) submitted unchanged project 88da217d6a6210e257f380addfe163bdac3d0be24a193488ffbae1954d9e6947 after four development checks. Receipt cf132261f729dec7d0e7d138b5add2d779ed809dad69c1be121d4393c50365f6 and review packet 876aa2b66a3f44f28ab62e4d8de544846d6d939fe36a087387dbc8e9fecf3001 are in the separate R8 study. Require both review roles before dispatching its strict assessment and clean replay.

Next, collect [prepared controls](https://github.com/hculap/Proven/actions/runs/50761926432), [CLI tests](https://github.com/hculap/Proven/actions/runs/50761926535) and the [protected PR](https://github.com/hculap/Proven/actions/runs/50762063801). Authenticate the protected observer before issuing a second clean check. T13 remains failed on R7. No second trial has been authorized. No sessions of the proposed replication have run. The two decisions on candidate scope remain open.

### 21 December 2026, 09:47 UTC

**R8 is still unqualified.** The [signed offer](evidence/sdk-r8/README.md) at 7dde37421827058d57ae24aa291c838d573a4dab passed publication and independent authentication. [Native HTTP, proof controls](evidence/intent-r8/README.md), [MCP transcripts](evidence/mcp-r8/README.md), [AG03](observations/ag03-50764891098/README.md) and [formal review](evidence/controls-r8/formal.md) are linked in the ledger. The unsigned installer exited 6 with 1,329 process observations awaiting review. Its timing worker succeeded. Keep the signed [installation, timing and update jobs](https://github.com/hculap/Proven/actions/runs/50764891098) and their review separate. The update worker completed. Collect all installation ZIPs, preserve the original outcomes and require an independently reviewed purpose ledger.

The [signed rehearsal](https://github.com/hculap/Proven/actions/runs/50770194740) passed. The [R8 Voting assignment](trials/frozen/r8-voting.json) at d7cd25f5feed6cbc5f123a4e74474e94bb37eb2c is live on [worker 156677352174](https://github.com/hculap/Proven/actions/runs/50772151871/job/156677352174), queue tip ab1c8ea8592c099c95281011c6e5560fe3d2ca39. Review the closed submission once, preserve all original attempts and use the exact submitted bytes for a separate clean replay. No cross-candidate credit. The R8 T13 scope and move of the unused R7B schedule still require separate owner decisions.

[Protected Inventory](https://github.com/hculap/Proven/actions/runs/50762063801), supplemental [CLI](https://github.com/hculap/Proven/actions/runs/50761926535), [prepared](https://github.com/hculap/Proven/actions/runs/50761926432) and [installed](https://github.com/hculap/Proven/actions/runs/50769878315) controls remain in progress. Seven prepared captures independently reviewed, eighth acquired. Preserve the current check before requesting a new one. The second clean checkout matched the source, tag and SDK descriptor using the [documented procedure](operator/reproduce.md). Next authenticate the base, audit N05, run the protected CI observer, then issue the independent reproduction.

### 21 December 2026, 09:20 UTC

**R7 remains FAIL.** [The clean checkout](evidence/reproduction-r7/README.md) completed at 7401ad6ebaa7fc51324fbec66a004ba59309ebcb. Both workers match the executable 315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d and canonical artifacts. Reopening both archives and running the comparison produced exit 3 for different hashed toolchain settings. [Independent comparison](evidence/reproduction-r7/REVIEW.md) confirmed this and the N05 defect. No successful extension exists to replay.

**R8 is under verification.** The immutable SDK and base candidate is 7dde37421827058d57ae24aa291c838d573a4dab, tree 483c0c1244a943ff13e2fb609c83dd53be8363ef. [Inventory](https://github.com/hculap/Proven/actions/runs/50761926433), [samples](https://github.com/hculap/Proven/actions/runs/50761926584), [history](https://github.com/hculap/Proven/actions/runs/50761926618), [MCP](https://github.com/hculap/Proven/actions/runs/50761926451), [sensitivity](https://github.com/hculap/Proven/actions/runs/50761926537), path-order and member-name controls passed their workers and acquisition. [Hello](https://github.com/hculap/Proven/actions/runs/50764045897) also matched its frozen corpus at b94480e6dd04a34b7237db77bba9234e9e7eb412. Independent review and publication in progress. [SI03 review](reviews/r8-si03/REVIEW.md) matched both comparison packets.

The [signed candidate workflow](https://github.com/hculap/Proven/actions/runs/50764891098) has two equal package results and a signed manifest. Authenticate and acquire the offer, verify the signature independently, review both clean installation traces and timing, then qualify the installed CLI and trial controls. [Protected base](https://github.com/hculap/Proven/actions/runs/50762063801), [CLI](https://github.com/hculap/Proven/actions/runs/50761926535) and [acceptance controls](https://github.com/hculap/Proven/actions/runs/50761926432) are in progress. Collect the first protected check before issuing another base check. Audit refusal inputs and prepare a fresh T14 comparison. R7B remains undispatched. No further T13 attempt or move of that registration has been authorized.

### 21 December 2026, 08:37 UTC

**R7 is FAIL. R8 is unqualified.** The [execution](evidence/eligibility-r7/execution/REVIEW.md) and [binding](evidence/eligibility-r7/binding/REVIEW.md) reviews agree on the cause. The still-running [R7 clean base reproduction](https://github.com/hculap/Proven/actions/runs/50742950640) cannot discharge the extension requirement. The protected base run 50646508453 on 7401ad6 remains the last confirmed full base qualification with the separate N05 gap.

Corrected the host at 37178295e2f00fc31d5c58f8a463b0dc26ef6a9a. [Review](reviews/r8-host/REVIEW.md) covers independent render arity, dispatch and refusal maps. Added [independent N05 checks](../tests/refusal_audit/README.md) at cee2fc4 and preserved both test maps under [the extension scope](trials/t13-scope.md). [SI03](../toolchain/review/RELEASE-017.md) and the original protected differences reproduce. The local reports are under out/input/rust/reports/r8 and the R8 evidence volume under r8/si03. The ledger reopens all affected rows.

Next run every affected native lane on one R8 source, verify the hosted operator records, match both N05 maps per case, qualify the distribution and run both clean reproductions on eligible inputs. Keep the failed R7 agent source segregated. No authorization to reset the original trial or move the unused R7B registration has been inferred. No additional T13 or benchmark sessions have started.

### 21 December 2026, 08:12 UTC

**R7 is FAIL.** The [one T13 submission](evidence/eligibility-r7/README.md) was refused by the framework. The agent used 349.216728747 active seconds and two iterations. The binding reader required one ignored input in every reply arm, while the declared path and query require two. The immutable [R7 session record](evidence/eligibility-r7/session.json) preserves the logs' identities and nine calls. No retry, repair or V11 credit. The [independent base review](evidence/original-r7/REVIEW.md) verifies G2–G4 on 7401ad6 but withholds N05. All 55 T11 refusals returned expected reasons. For 51 fresh refusals the CLI omitted the available input maps.

[T14 base](https://github.com/hculap/Proven/actions/runs/50742950640) is running. It cannot replace extension replay. No R7B participant has started. Its initial offline ticket remains undispatched. Owner decisions are pending for the unused benchmark schedule and a fresh extension policy for the corrected SDK. Preserve all original records. No inference of approval from elapsed time.

A separate development checkout in `out/input/candidates/r8-fix` holds corrections to render arity and refusal identity. Run `out/input/rust/dev-r8 cargo test --locked --offline --all-targets` and `out/input/rust/dev-r8 cargo clippy --locked --offline --all-targets -- -D warnings`. First results are in `out/input/rust/reports/r8/n05-{first,clippy}.log` with 115 tests passed and 40 external or specialized cases skipped locally. Next complete independent history and receipt mapping checks, exercise the real caller and all failure paths, review the candidate against the protected R7 inputs, requalify the SDK and rerun affected checks. No replacement release is qualified.

### 21 December 2026, 07:46 UTC

**[T13 policy approved](trials/r7-eligibility/README.md).** The owner approved the exact 78d62e9 policy. Both independent technical decisions and the [sealed record](trials/r7-eligibility/review/review.json) bind that same digest. The single T13 client takes priority over [the frozen R7B schedule](trials/frozen/r7b-benchmark.json) published at 8e2533f. The first R7B ticket was prepared and offline-probed only. It must be reparented to the actual protected queue head before dispatch, preserving its three assignments and order unchanged. No R7B client has been launched.

Next issue T13 from a fresh checkout, isolate and measure the entire attempt, authenticate and review its submission, then run the independent clean replay if successful. The T14 base worker is running on the unchanged R7 source. Last verified protected base 7401ad6. All trial and release decisions remain open.

### 21 December 2026, 07:44 UTC

**[R7B order frozen](trials/frozen/r7b-benchmark.json) before participant dispatch.** The clean controller at 4f19bcf79954e270de852653c8e42a022c77b52f used the signed R7 SDK. All 30 new trial IDs are distinct and every visible input pack is byte-identical to its original counterpart. The [prospective rule](reviews/r7b-study-controller.md) requires all first outcomes and forbids replacements. An initial test discovery pattern matched no tests at the controller root. Explicit campaign, isolation, scoring, transcript and evaluator suites passed 55 tests, with 33 additional assessment and written-task checks. No measurement credit for discovery or pilots.

Next issue consecutive independent batches after offline isolation checks. Retain the protected control commits, client receipts and original worker logs. Await the exact T13 owner decision and prioritize that session between batches. T14 base at [50742950640](https://github.com/hculap/Proven/actions/runs/50742950640) is running. G8 and release issuance remain open.

### 21 December 2026, 07:42 UTC

**[Original R7 benchmark closed incomplete](evidence/study-r7/README.md).** Preserved all 30 clients, 190 metered requests, all 60 review receipts and every incident. The technical and disclosure review independently matched all 192 proposed files. I verified the copied disclosure note and all 193 published checksums, and reproduced the comparison exactly. The score is 10/10 A, 8/10 B, 9/10 C. Two clients stopped and GitHub lost one independent replay. No false acceptance or human intervention was observed. No retries or pooling. See [R7B prospective rule](reviews/r7b-study-controller.md).

Publish the scoped pilot audit and register the separate replication on a clean controller. [T14 base](https://github.com/hculap/Proven/actions/runs/50742950640) is running. [T13](trials/r7-eligibility/README.md) is awaiting owner approval of the exact policy after both technical reviews. No measured T13 or R7B session has started. The last qualified native base remains 7401ad6. G7 is verified at ec26f88. G8 and release issuance remain open.

### 21 December 2026, 07:35 UTC

**[G7 independently verified](evidence/g7-r7/REVIEW.md).** Reviewed 7401ad6ebaa7fc51324fbec66a004ba59309ebcb, including executable and negative controls, against d5d9e7f. Rechecked all 115 file digests and seven common source trees. Shared proof and concrete instantiations retain the [documented host assumptions](evidence/controls-r7/formal.md). G7 covers the declared profile, including the independent Voting trial.

Original R7 benchmark closed with 21 passes, six correct refusals and three errors. Publication review is underway. The [R7B pilot](https://github.com/hculap/Proven/actions/runs/50747627078) returned the expected exit 4 on both supplied defects without a model session. Review the pilot and publish the original before freezing the replication. [T14 base](https://github.com/hculap/Proven/actions/runs/50742950640) is running. The [exact T13 policy](trials/r7-eligibility/README.md) has both technical reviews and still awaits the owner's decision. No T13 participant started. Release adjudication remains open.

### 21 December 2026, 07:07 UTC

**M4 verified on the signed R7 source.** [Original PR](evidence/qualification-r7/README.md) and [independent CI review](evidence/controls-r7/ci/REVIEW.md) agree on the required success and separate wrong-verdict refusal. I rechecked both IDs through GitHub and the 71 observer file digests. Both report validators agreed on all 2,813 attached files. These are PR results only. The [supplemental CLI failures](evidence/qualification-r7/supplemental.md) were reproduced with the original trace files. The [R7 agent instructions](observations/ag03-50648173839/README.md) match the client demonstration bytes. [Voting](evidence/voting-r7/README.md) is published at e48804d with the unmodified submission, verified and replayed. A separate reviewer is assessing the complete G7 scope.

**In progress.** [T14 base reproduction](https://github.com/hculap/Proven/actions/runs/50742950640) is running. [T13 policy](trials/r7-eligibility/README.md) received technical verification and execution decisions. Waiting on the domain owner before registration. First R7 scoring has all 30 receipts, 27 assessed outputs and three linked incidents with external verification and execution reviews underway. [R7B](reviews/r7b-study-controller.md) has new static reviews, no measured participants, and [model-free checks of the initial AI04 and AI05 failures](https://github.com/hculap/Proven/actions/runs/50747627078) running. Keep the earlier study and complete its publication before any new roster starts.

**Next steps.** Seal T13 only after approval. Preserve one warmed, unassisted measurement. Collect T14 with the original [instructions](operator/reproduce.md), replay the exact extension without a model, then evaluate the four authenticated roles through [adjudication](../toolchain/adjudication/DOSSIER.md). Finish all controls, evidence reviews and final decisions before release. Earlier R6 files remain available in exact secondary compression under the ignored input store. Restore old qualification captures from that directory with `python3 -IBS ci/compact-r7/hold.py restore 50617985259/original/qualification.tar.zst 50628268612/original/qualification.tar.zst`. The two archived study sets use `python3 -IBS coldlong.py unpack study/series-r6 study/assess-r6` from the same directory.

### 21 December 2026, 06:38 UTC

**Protected R7 baseline passed.** The [measurement](evidence/qualification-r7/measurement.json) for [50646508453](https://github.com/hculap/Proven/actions/runs/50646508453) binds source `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`, strict run `p-a1e94487b725b703d82ce729d42fcbb6`, [check 156278313051](trials/r7-eligibility/prerequisites/check.json) and inventory ELF `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d`. The [reviewed prerequisites](trials/r7-eligibility/README.md) include all T01–T12 results. Local audit rechecked 5,633 entries. Standalone supplemental run 50646451944 also lost a traced process in attempt 2. Both independent failures are retained and receive no credit. Protected negative 50646620245 and its [decision observer](https://github.com/hculap/Proven/actions/runs/50741840784) rejected the wrong verdict as required.

**T13 and T14.** The [policy proposal](trials/r7-eligibility/policy/policy.json) at 78d62e9 came from [model-free freeze 50742468566](https://github.com/hculap/Proven/actions/runs/50742468566). Await three bound approvals before registering the only measured trial. No participant has started. [Second clean base run 50742950640](https://github.com/hculap/Proven/actions/runs/50742950640) is running under controller `1a52b13c52926f85e5420f4a5e6f128225254ae6` and check 156582273836. Acquire its evidence with the [documented procedure](operator/reproduce.md), compare strict outputs, then pair with the replay of the untouched T13 changes. Clean scratch and issued ticket logs are in `out/input/ci/t14-r7`.

**Additions.** Independent R7 Voting review passed for the original and clean assessment. The first R7 benchmark has all 30 receipts and nine written assessments. [AI04-B and AI10-C](https://github.com/hculap/Proven/actions/runs/50658766220) ended interrupted with client exit 1 during a service disruption. No specific provider cause is inferred from their hashed errors. [AI10-B replay](https://github.com/hculap/Proven/actions/runs/50660522101/job/156328972866) lost the worker. Preserve every result, record the three incidents, publish the complete comparison separately and review any independent replication before registration. No cell may be replaced. The coordinator resumed at 06:17 UTC after account access returned. Finish the decisions, diagnostics, trial and release reviews before any final gate claim.

### 20 December 2026, 18:00 UTC

**R7 remains unqualified.** The [first standalone attempt](https://github.com/hculap/Proven/actions/runs/50646451944/attempts/1) failed on an interrupted process trace during the deliberate timeout. The trace and both incomplete assessments remain in the ledger. [Attempt two](https://github.com/hculap/Proven/actions/runs/50646451944/attempts/2) is a fresh full job on the same 7401ad6 source. No timeout or observer rule changed. The [protected baseline](https://github.com/hculap/Proven/actions/runs/50646508453) is still running. Authenticate it, record the independent CI observer and require a successful protected baseline before submitting a T13 policy for review.

Both [R7 Voting assessments](https://github.com/hculap/Proven/actions/runs/50655606013) matched the submitted source and ELF. Independent review precedes publication of the example. All [prepared decision groups](https://github.com/hculap/Proven/actions/runs/50646451915) matched an independent full replay. Eight written benchmark decisions have authenticated results. The [last campaign group](https://github.com/hculap/Proven/actions/runs/50658766220) is in progress. Complete the remaining seals, hidden assessments and disclosure review before scoring. The catalogue packager has passed its offline controls and cannot award a release.

### 20 December 2026, 17:26 UTC

**R7 distribution verified.** [Corrected qualification 50655972580](evidence/sdk-r7/README.md) at controller 1627c90 and signed source 7401ad6 passed. The independent [technical review](evidence/sdk-r7/REVIEW.md) covers SDK01–06, SI04 and SI05. Both original observer failures remain visible. Original ticket 50655760836 overstated the publication count. The corrected review separates twelve successful publications from two failed theorem builds, with the same unaltered technical evidence.

The Voting session is closed. Separate post-submission reviews allowed assessment and clean replay in 50655606013. Benchmark groups one through three have closed, four through eight have been issued and nine and ten remain. First benchmark grading group 50656138314 is running. Preserve source, failed calls, arm history and every reviewer decision. The remaining AG05 group, controlled base 50646508453 and CLI 50646451944 are active. Capture each independently, then start the protected extension freeze and T14 base comparison only after the controlled approval.

### 20 December 2026, 17:08 UTC

**R7 trials under way.** The [frozen schedules](trials/frozen/) at 8389153 bind signed SDK 0.1.6. Voting 50652656559 and the first benchmark group 50652812499 closed. Independent grading and clean replay are outstanding. Groups 50652887831, 50654327368 and 50654425783 have started. Keep each session, including failures, and use the registered order. The [MCP review](evidence/mcp-r7/README.md) and [SI01 map](evidence/intent-r7/REVIEW.md) correspond to the same source 7401ad6. The last published review revision was 2e4f24b.

**Signed installer audit.** Installed controls 50650343600 passed and replayed. In 50648173839 timing, upgrade and standalone passed. The installed observer stopped for purpose review at check/432 after a successful quickstart. Reconcile both raw histories and the signed package before seeking qualification. Base 50646508453, CLI 50646451944 and the remaining AG05 controls in 50646451915 are still running. After receipt review, record the base subject for T13 and request approval for its exact protected extension policy. No T13 agent has been started.

### 20 December 2026, 16:43 UTC

**R7 published as a prerelease.** [Candidate](evidence/sdk-r7/README.md) at 7401ad6ebaa7fc51324fbec66a004ba59309ebcb has two equal build outputs, independent signature and publication checks, and verified trust kit 11e29f5b5622eb720cab5787b033f3cedf893cc7f16f3768fb6be891ea8c8c4a. Both the release operator and the independent reviewer reconstructed [the descriptor](evidence/sdk-r7/descriptor.json) 88bb9134a1ce13921325f4cbb77bb4691f46d6ecc55a385282ff82dd83109024. The unsigned install command 50646451923 exited 6 after the quickstart because one compiler path remained unclassified. Preserve that finding. The signed update passed, including nine negative cases. The separate signed install pair, timing and technical purpose audit remain open under 50648173839.

The [native sensitivity study](evidence/sensitivity-r7/README.md) passed 16 linked checks. The [R7 study registration](https://github.com/hculap/Proven/commit/811603be525efdde633c4bcaf483c54d6192af98) binds nine independently reviewed scopes. Model-free calibration 50650339449 passed on the signed release, with [initial diagnostic controls](https://github.com/hculap/Proven/actions/runs/50651187020) running. MCP 50646451912 passed on the source candidate and the transcript review is in progress. AG05 50646451915 and installed observations 50650343600 are active. Protected base 50646508453 and standalone CLI 50646451944 are still running. A second checkout has verified the [R7 reproduction procedure](operator/reproduce.md) through acquisition and descriptor recovery only.

Next authenticate both initial diagnostics, publish the fixed independent schedules and exercise G7 and G8. Complete CI, installation, timing and decision replay. Use only a successful authenticated base for T13 preparation and owner review. Preserve all earlier outcomes separately. No T13 participant has been admitted and neither release gate set has passed.

### 20 December 2026, 16:18 UTC

**R7 selected.** The product subject is 7401ad6ebaa7fc51324fbec66a004ba59309ebcb with tree de36f94637edd057f76b9dbf5d2eb14c0efff0d8. SI03 [release review](../toolchain/review/RELEASE-016.md) and preflight build 50646451923 match the unsigned archive inputs. The protected tag sdk-v0.1.6-r7 started [two independent builds](https://github.com/hculap/Proven/actions/runs/50648173839). Anchor 45b73c6c8fb7610abba2e3de5d2f1764e49bba5a62b9aa91a9f26bf652c0c038 agrees with both local reconstructions. Signing, clean installs and qualification remain open.

The R7 [native observations](evidence/intent-r7/README.md) include [M3](https://github.com/hculap/Proven/actions/runs/50646451880), samples 50646451865, history 50646451853, ordered captures 50646451889 and the [approved member-name comparison](evidence/membernames/README.md) 50646451882. A separate Hello observer at 3d19124 exercised the original sample ELF. Protected base qualification 50646508453, CLI 50646451944, MCP 50646451912, decision faults 50646451915 and linked sensitivity 50646451856 are running. The negative control 50646620245 published a failure on the deliberately substituted checker.

After the independent archive and provenance checks, pin the installed R7 descriptor, register qualification, and obtain two reviews for the separate G7 and G8 studies. Authenticate the protected subject, audit the decision consumer and freeze the T13 extension scope for owner and technical review before measurement. No T13 participant or T14 reproduction has run. The earlier R6c base and its consumer 50646157696 have now been independently replayed and retained for diagnosis.

### 20 December 2026, 15:50 UTC

**M5 selection in progress.** At 7f090af519eeb7ba6835760a05e86a2742fb61bc the product has the verified historical reader experiment, independent binding for long schemas and corrected cleanup for replay and timeout. [Paired member observations](evidence/membernames/README.md) verified 29 requests per executable with only the four intended changes. The [cleanup reproducer](reviews/r7-scratch.md) retained zero of 32 private roots after repair. Recheck both changes at the exact release revision.

The R6c protected check 156221112239 succeeded. Acquisition of run 50628268612 and the separate consumer probe 50646157696 are in progress. Standalone R6c failed, so it remains a diagnostic record. Unsigned reference 50643487957 has a verified build and pending installed checks. CLI 50642704429 covers an intermediate reader.

Next review the exact SI03 proposal against a0003a2, freeze the corrected source with one complete consumer roster and launch native, SDK and protected qualification. Recheck signatures, distribution, trials, B15 authorization, T13, T14 and the release proof on the selected inputs.

### 20 December 2026, 15:37 UTC

**M5 remains open.** Reference e25f326aa7e0a60bca18f5851b8498389140790f passed fresh native M3 (50643487973) and samples (50643487984). The owner and independent technical review approved [member names](reviews/r7-member-names.md) before the correction. Both 10,206-byte fixture builds failed on Rattle's single constant proof limit, with no wire observation. Preserve both, implement chunked schema projection and separate verification, repeat both original and corrected reader controls. R6c standalone 50628242810 failed at final capture on a residual link. Investigate private cleanup without relaxing the rejection. The approved release inputs for R7 have yet to be selected.

Active jobs at the last poll were 50628268612 (R6c controlled qualification), 50642704429 (pre-correction CLI) and 50643487957 (reference unsigned SDK). Recheck SI03, CLI and the controlled qualification after the engineering fixes. Then authenticate the signed release, start the frozen trial processes, obtain the exact scope votes for T13, and execute independent replays, T14 and release review. See [matrix](REQUIREMENTS-MATRIX.md) and [source map](implementation-paths.tsv), checked with python3 -IBS tests/evidence/matrix.py --profile expanded.

### 20 December 2026, 14:57 UTC

[Independent G7 review](reviews/r6/general.md) confirmed the [Voting session and replay](evidence/voting-r6/README.md) at b2647b4. Both jobs of 50633371064 matched the actual trial sources and returned the same ELF. The same review identified two general-v1 defects outside that trial. R6 is superseded for final selection. The most recent verified base remains 33b8dca on 50617985259. Runs [50628242810](https://github.com/hculap/Proven/actions/runs/50628242810) and [50628268612](https://github.com/hculap/Proven/actions/runs/50628268612) at e622f4cd are still in flight. Authenticate and preserve their logs. Neither is the new base. The [acceptance review](reviews/r6/acceptance.md) records real controls still needed before the decision operator can issue anything.

Corrected the capture-order audit at c50d74e. The red then green reproducer and safe deadline-log link at b44c5c9 are under out/input/ci/paths7. SDK 0.1.6 version reserved at feb381a. The [technical recommendation on field names](reviews/r6/MEMBER-NAMES.md) needs the independent owner decision. Finish the separate path-order native exercise, freeze the corrected sources, re-establish SI03 and publish and authenticate the signed candidate. Repeat all product-dependent checks under that candidate including B15, G7 and the full G8 series. The [matrix](REQUIREMENTS-MATRIX.md) reopens those rows. T13 remains unstarted. Issue the policy proposal only after fresh qualification, then obtain the three reviews and allow one session. Acquire an independent T14 checkout of the same source and replay the recorded extension without another model. No release authorization yet.

### 20 December 2026, 14:24 UTC

M4 and B16 have baseline evidence. Latest protected success remains [50617985259](evidence/qualification-r6b/README.md) at 33b8dca9e389ad17a91be17f26c852e53cca5742. [Standalone 50617944565](https://github.com/hculap/Proven/actions/runs/50617944565) also passed. Its measurement out/input/50617944565.review.json hashes to 51ccaba485691dbeafbdcc8ebf9d63b289807ea47aa9883552b5c396f56cc6d6. Application p-7dbd3b2cd30fb12543bf135601b5ffaa, report 84f6d8c8822d7aa8ef724ef3016b268425442530194a27d53feb0680fd4dc0ea, identical published ELF b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3. [Independent CI checks](evidence/controls-r6/ci/REVIEW.md) confirmed the protected positive, negative and 61 observer cases. [Operation review](evidence/intent-r6/README.md) covers Inventory, Hello and Echo. The [R6 benchmark](evidence/study-r6/README.md) closed all cells with eight passes and two correct refusals per arm. The [Voting replay](https://github.com/hculap/Proven/actions/runs/50633371064) is running after a lost runner on the first R6 assessment pair with matching tooling. Preserve the first rejected controller input and all worker loss records.

The [operator-only T13 preflight](trials/r6b-eligibility/README.md) is superseded. No T13 agent, vote or grant. Use only a newly frozen proposal incorporating assignment digest 2e8d826fa6e577270a743f4b7139640e5dc543bb04caf229aea128b022183b5b. Calibrated subject e622f4cd2a2f13959a33a4510a006a1796a455c6 is still running [standalone](https://github.com/hculap/Proven/actions/runs/50628242810) and [protected](https://github.com/hculap/Proven/actions/runs/50628268612). Capture live check 156221112239 and authenticate both archives before issuing any new check on this subject. Run observer 174917771123305d06abccd62385943a84be911f, which reproduced the refused checker measurement byte for byte. Obtain three decisions on the new policy and register exactly one trial. Reproduce base and extension independently, audit four run trees, collect native and public evidence decisions and exercise actual release refusal controls before final review.

### 20 December 2026, 13:55 UTC

[First protected PR success](evidence/qualification-r6b/README.md) at 33b8dca9e389ad17a91be17f26c852e53cca5742. [Run 50617985259](https://github.com/hculap/Proven/actions/runs/50617985259) passed T01–T12. All 5,627 files and the protected GitHub record matched. The accepted report is 26321cc5…, native application ELF b4a7535a…. A second reviewer is checking the exact records. [Reacquisition](evidence/controls-r6/README.md) also matched all 12 prepared groups and [CI observer 50632959572](https://github.com/hculap/Proven/actions/runs/50632959572) matched 61 controls. The first two log reads failed on formatted GitHub logs. R6 protected run 50614553733 and standalone 50613417596 failed and remain distinct.

[Standalone 50617944565](https://github.com/hculap/Proven/actions/runs/50617944565) and calibrated e622f4cd [standalone 50628242810](https://github.com/hculap/Proven/actions/runs/50628242810) and [protected 50628268612](https://github.com/hculap/Proven/actions/runs/50628268612) are active. Prefer the reviewed timeout calibration for the final control pair. Reacquire its protected evidence and original checker refusal, use its consistent B15 authority to freeze the §11.1 proposal, obtain the three actual reviews before issuing the only T13 session, and use the exact same base inputs for T14.

All 30 benchmark submissions and their assessments were authenticated. The two independent reviews use subjects d64b77a91b0f55261c5ace12dc2f2d2084240e4133caa4d778583ad9f46efd66. All three AI10 pairs matched. The separate [Voting replay](https://github.com/hculap/Proven/actions/runs/50626503625) lost runner contact after the primary succeeded. [50633371064](https://github.com/hculap/Proven/actions/runs/50633371064) repeats only the assessment on a byte-identical assignment. Preserve all incidents and the original submission. Reconcile results, finish independent disclosure, publish the benchmark and Voting records, then complete SI and the release audits. No T13 assignment or release is claimed.

### 20 December 2026, 13:09 UTC

[MCP public evidence](evidence/mcp-r6/README.md) matched the original source-built host. [The CI observer](../toolchain/decision_ci/README.md) at 4890594 binds [protected e622f4c](https://github.com/hculap/Proven/actions/runs/50628268612) and disposable refusal 50628315450. The admission note predicted an earlier rejection than observed. The checker import refused the wrong digest after checkout. The external check failed and the secondary cleanup error remains recorded. Standalone 50628242810 also running. Verify both, preserve earlier attempts, then run the positive observer only on an actual success.

Nine R6 written assessments matched. Voting primary passed. Replay and project assessments 50626503625, 50626666571, 50628105525 and 50628923014 are active, along with the remaining session in 50625893377. Continue closed-session independent grading and wait for protected baseline before T13 enrollment.

### 20 December 2026, 12:58 UTC

[Signed SDK](evidence/sdk-r6/README.md) install instructions checked. [MCP 50619920740](https://github.com/hculap/Proven/actions/runs/50619920740) passed, including original PID guard. [Timeout calibration](reviews/timeout-calibration.md) reviewed and tested offline. Next run a fresh protected pair with the revised measurement. Keep the four prior standalone and protected evaluations 50613417596, 50614553733, 50617944565 and 50617985259 separate.

All R6 study sessions issued. Written grading matched eight closed sessions. Voting assessment 50626503625 and project assessments 50626666571, 50628105525 active. Capture the remaining sessions, complete independent reviews and grade without participant intervention. No T13 enrollment before the protected baseline succeeds. No final release conclusion yet.

### 20 December 2026, 12:26 UTC

[Signed SDK R6](evidence/sdk-r6/README.md) independently cross-checked including the two original classifier failures. [CLI and MCP controls](https://github.com/hculap/Proven/actions/runs/50613417610) matched in all 12 groups tied to 33b8dca. Review controller 7acba27 and public frozen schedule d5655e9 govern [Voting](https://github.com/hculap/Proven/actions/runs/50622185019) and the separate AI study. Voting closed and authenticated. Provisional external binding maps first lacked three example parameters and then the submitted property identifiers. Both rejected drafts remain in the private review. No participant bytes, criteria or budgets changed. Two independent post-submission reviews must precede grading.

R5 protected evaluation 50608239894 failed the real timeout launch check. Investigate that capture. R6 protected evaluations 50614553733 and 50617985259, standalone 50613417596 and 50617944565 and MCP repeat 50619920740 require terminal capture. For 50617985259 authenticate the check, prerequisites and AG05 observer before starting the independent second checkout. Continue the scheduled sessions, authenticate closed archives, judge sealed submissions and retain every first outcome. No T13 attempt has started. After the first clean qualification run the model-free policy freeze and request exact owner and technical decisions before opening a client. The T13 offline corrections at d8e6c3d and ae1b305 leave the approved business rules unchanged. Release remains open.

### 20 December 2026, 12:02 UTC

[R4 benchmark](evidence/study-r4/README.md) committed cb64e5b. Original return 5, no G8 approval. All 30 reviewed first outcomes, including seven interrupted sessions, preserved. [R6 study admission](reviews/r6-study-controller.md) at 7acba27 and both [precommitted schedules](https://github.com/hculap/Proven/commit/d5655e9579a5ed7ee8d51f8583670223f62f16f6) precede [Voting](https://github.com/hculap/Proven/actions/runs/50622185019) and [the first batch](https://github.com/hculap/Proven/actions/runs/50622248978). Issue only consecutive new slices. Retain every original attempt. Resume from `out/input/study/series-r6` and the existing branch parent. No measured T13 or final operator authorization yet.

R6 published source 64916fd. The [starter materials](observations/ag03-50616100686/README.md) matched both earlier agent clients. [Installed decision controls](https://github.com/hculap/Proven/actions/runs/50619066562) and [sensitivity](https://github.com/hculap/Proven/actions/runs/50614989823) passed their independent replays. R6 first signed installation needs independent execution-purpose review of one unresolved launcher. Keep the original result. Second installation and controller qualification pending. [CLI](https://github.com/hculap/Proven/actions/runs/50617944565), [external baseline](https://github.com/hculap/Proven/actions/runs/50617985259), [MCP](https://github.com/hculap/Proven/actions/runs/50619920740), [primary](https://github.com/hculap/Proven/actions/runs/50614691905) and [later loss controls](https://github.com/hculap/Proven/actions/runs/50613417610) remain under observation. Next authenticate the other install, replay both independent classifications, join all checker consumers, and inspect B15 before freezing T13.

### 20 December 2026, 11:36 UTC

Signed candidate [R6](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.5-r6) is published from `64916fd78fb5caae1594e6f947affdd383a748bf`. The independent verification package SHA-256 `c2965108a70089f71e654fca29b279c603c4c72e122b9d5c96949120d833771e` went to the owner outside the release. The upgrade evidence passed independent inspection. [R5 findings](evidence/sdk-r5/README.md) preserve two failed initial classifications and the separate failed loss tests. R6 product remains under review.

The [MCP run](https://github.com/hculap/Proven/actions/runs/50614989756) refused PID 23055 on the first observation before any request to it. Both production hash and listener remain mandatory. No unobserved request or retry gets credit. The [separate observation](https://github.com/hculap/Proven/actions/runs/50619920740) retains those checks. R4 subjects sealed for two independent reviewers. Seven lost workers retained. Model-free R6 calibration sent eight successful commands in 50619077449.

Next authenticate calibration, the [installed controls](https://github.com/hculap/Proven/actions/runs/50619066562), all primary and late decision groups and both signed installation observations. Inspect standalones 50617944565 and baseline 50617985259 before authorizing any T13 session. R4 assessment, R6 sensitivity and cold qualification remain separate. No trial of T13 or final-release authorization yet.

### 20 December 2026, 11:17 UTC

**M4 is open.** Last reviewed base 33b8dca9e389ad17a91be17f26c852e53cca5742 has the same Rattle, AnTT, Rust CLI, contracts, checker and framework as R6 at 64916fd. The original signed R5 distribution qualified at [50617034595](https://github.com/hculap/Proven/actions/runs/50617034595), including independent review of both original installation refusals. Its checker-loss attribution failures remain failures. R6 is [building at its protected tag](https://github.com/hculap/Proven/actions/runs/50616100686) with two matching archives. Recheck signing and the public installation, issue a separate trust package, run the signed model-free rehearsal and new installed controls.

**T12.** At d9de7ba, [50605484948](https://github.com/hculap/Proven/actions/runs/50605484948) failed T12 and the private test-theorem diagnostic. The [technical reader review](reviews/t12-records.md) reproduces the former on all 68 real inputs and confirms the correction without changing product semantics or test expectations. Keep the 0.1.4 validation correction and the R6 deadline correction. The new [standalone](https://github.com/hculap/Proven/actions/runs/50617944565) and [protected](https://github.com/hculap/Proven/actions/runs/50617985259) runs must still pass. The earlier ones 50608239731, 50608239894, 50613417596 and 50614553733 use the original reader and remain in the record. The paired wrong-checker observation is [50618063045](https://github.com/hculap/Proven/actions/runs/50618063045).

**In parallel.** R6 Hello, Echo and history observations passed independent replay. R6 sensitivity, MCP and 12 AG05 groups remain under assessment. For R4, five lost-worker cases are sealed and two await their original deadlines. Finish scoring and publication, then freeze the next distinct benchmark with the reviewed warmup. No T13 trial has started. Its external prerequisites, registration and scope votes remain mandatory.

### 20 December 2026, 10:54 UTC

**M4 remains open.** Candidate 64916fd78fb5caae1594e6f947affdd383a748bf (R6, version 0.1.5) passed the [distribution stage](https://github.com/hculap/Proven/actions/runs/50614497375/job/156178106012). The 1,652 input paths match. Technical review, protected registration, tag, independent signed builds and fresh qualification still required. The [R6 protected evaluation](https://github.com/hculap/Proven/actions/runs/50614553733) started on that revision. The isolated checker-substitution [negative](https://github.com/hculap/Proven/actions/runs/50614660832) refused as required. Preserve the secondary cleanup error. See f74e114 for Begin pins and 8591de2 for the related sample, history, MCP and sensitivity repeats. Standalone CLI 50613417596 and AG05 groups 50613417610 and 50614691905 are active. All seven retained prerequisite checks passed and all three specification tamper probes stopped before a child.

**Other evidence in flight.** Signed R5 update, timing and model-free rehearsal passed. The nine initial R5 CLI/MCP groups passed independent byte replay. Wait for 50610477243, 50612504448 and both R5 installations. Retain the R5 protected run 50608239894 and both standalone traces including 50605484948. Finish R4 incident records after clients stop on their original clocks. Score all thirty assignments, publish the reports and preserve all attempts. No T13 agent has started. Its prerequisites are a successful protected evaluation, authenticated release, separate scope reviews and an approved policy.

### 20 December 2026, 10:35 UTC

**M4 remains open.** Last signed candidate [R5 at e3e2d4e](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.4-r5) has two matching archives, an independently authenticated descriptor and an actual successful signed Hello calibration. Keep R5 installation and timing review open. The R4 strict failure was traced to an unsupported event for PID 207634 in the survived case. Its missing capture affected both T11 and T12. The R4 benchmark still has five live clients. The timeout incidents for AI06-C and AI04-B are recorded, with incomplete projections preserved. No new measured series yet.

**Current product** 9f7a2e8 (0.1.5). The focused regression reproduced INDIRECT_PATH where an early checker denial must stay CHECKER_REJECTED. The fix and two deadline tests passed locally. [R6 CLI](https://github.com/hculap/Proven/actions/runs/50613417596) and [late losses](https://github.com/hculap/Proven/actions/runs/50613417610) started on 56fdd27. Still collect [R5](https://github.com/hculap/Proven/actions/runs/50610477243) and [q5](https://github.com/hculap/Proven/actions/runs/50608239894) exactly as run. The signed SDK changes again, so regenerate the independent SI03 comparison, test real denials, review the candidate and issue a new qualification, controls and signed descriptor. Use 0.1.5 for the next new series only after its model-free calibration. Do not mix 0.1.4 and 0.1.5 receipts. T13 remains unstarted.

**Retention.** GitHub keeps the failed standalone CLI archives of 50571741984, 50582746382, 50587614119 and 50594270485 through March 20 under their original metadata. Each was fetched a second time and matched byte for byte before dropping the duplicate local scratch copy. Local raw job logs, selected logs, analyses and the per-job `remote-scratch.json` receipts remain. Restore an exact download with `cd out/input && python3 -IBS copies.py --restore RUN` before expiry. For a cold tree use `python3 -IBS cold.py unpack RELATIVE_PATH` from the same directory. Cold storage keeps a complete mode, timestamp and digest index.

### 20 December 2026, 10:11 UTC

**M4 remains open.** Last shipped Voting sample 99c7fee, verified against signed 0.1.3 R4. See [the independent trial](evidence/voting-r4/README.md). [Protected R4](https://github.com/hculap/Proven/actions/runs/50594270667) failed independent controls after proof, tests and mutations in p-e3c182ac54dba9d009087e9c8e20bd4b. Report rejected with exit 5, publisher exit 3. R4 study closed assessments and conduct checks are joined for 23 submissions. Keep the two product errors, interrupted download and its supplementary judgment separate. Seven lost workers still have live client clocks. Do not retry. After timeout bind incidents, get independent decisions and publish all outcomes.

**Current candidate** [sdk-v0.1.4-r5](https://github.com/hculap/Proven/actions/runs/50610002878), source e3e2d4ef1c64905306d41a75a3599aa48f7998e1. Both compiler receipts and comparison replayed. Verification, installation and qualification remain open. After publication authenticate the signed descriptor, rerun installed faults at 8f97501, review purpose evidence, run model-free calibration and review a fresh isolated series. Keep the unsigned preflight separate. Use the signed digests from the matrix. [Protected q5](https://github.com/hculap/Proven/actions/runs/50608239894), [CLI](https://github.com/hculap/Proven/actions/runs/50608239731), [preflight](https://github.com/hculap/Proven/actions/runs/50608239781), [checker controls](https://github.com/hculap/Proven/actions/runs/50608239766), [later losses](https://github.com/hculap/Proven/actions/runs/50610477243) and [installed R4](https://github.com/hculap/Proven/actions/runs/50610785781) are under evaluation. Authenticate individual receipts and inspect any refusal for its actual cause. Only a successful q5 and independent review permit the T13 policy freeze. No T13 attempt, reproduction or final decision yet.

### 20 December 2026, 09:40 UTC

**M4 remains open.** Last signed SDK b74b546 (0.1.3 R4). No qualified inventory baseline. Original T13 has not started. The R4 Voting submission passed [both independent runs](https://github.com/hculap/Proven/actions/runs/50601356638) without edits. The sealed publication projection in `out/input/study/voting-r4-public` is under separate disclosure review. R2 remains failed. [R4 conduct](https://github.com/hculap/Proven/actions/runs/50605342968) completed. Finish the timed clients including all worker-loss cases, retain every receipt and incident, authenticate all assessments, have two independent reviews, then publish the complete R4 ledger. No replacements. Preserve the interrupted AI05-A grade and independent assessment 50608628993. Before a distinct series, calibrate host telemetry 1756805 and uniform prewarming on the signed SDK without a model.

[Protected q3](https://github.com/hculap/Proven/actions/runs/50587614219) failed semantic comparison and CLI controls, [q4](https://github.com/hculap/Proven/actions/runs/50594270667) still running. R4 CLI 50594270485 failed on trace rendering and validation rejection handling. Preserve control 50605484948. Source corrections bbbc9cc and 612a162 passed both archived private rejection cases, two BEP replays and offline Rust tests. The R4 MCP observation 50603265301 is captured. Independent execution checks at 50606060350 remain open.

R5 candidate e3e2d4ef1c64905306d41a75a3599aa48f7998e1 (0.1.4) has active [preflight](https://github.com/hculap/Proven/actions/runs/50608239781), [protected qualification](https://github.com/hculap/Proven/actions/runs/50608239894), [CLI](https://github.com/hculap/Proven/actions/runs/50608239731) and [decision controls](https://github.com/hculap/Proven/actions/runs/50608239766). Original branch protections intact. Sole-checker substitution refused in [50608340301](https://github.com/hculap/Proven/actions/runs/50608340301), check 156158846501. Submit observer dbf0433 only after matching protected success. Audit preflight and independent source review before signing from `out/input/candidates/r5/clean`. After signed installation and baseline success, extract the authenticated qualification prerequisites, freeze the exact extension ticket, request the owner’s policy decision against those bytes and collect independent reviews before starting the one T13 trial. T14 and both release dockets remain pending.

### 20 December 2026, 08:53 UTC

[R2 study and transcripts](evidence/study-r2/README.md) are public. The [R4 Voting primary](https://github.com/hculap/Proven/actions/runs/50601356638/job/156136832484) completed. Its independent replay and the [second assessment batch](https://github.com/hculap/Proven/actions/runs/50602572446) are in progress. AI01-A failed during the unit test evidence check. The original signed SDK and unchanged witness remain frozen. AI06-C lost its host on [set 2](https://github.com/hculap/Proven/actions/runs/50599029095/job/156129550875). Preserve the full client clock and all unavailable outcomes. Set 8 is running on 50604063058. Next run the final scheduled set, complete independent post-reviews, reconcile and publish the full cohort. No model replacements in this cohort.

Protected q3 (50587614219), q4 (50594270667), standalone CLI (50594270485) and R4 sample, history and MCP observations (50603265389, 50603265273, 50603265301) remain under observation. The [T13 controller fix](https://github.com/hculap/Proven/commit/f629cf9) passed nine staging and sixteen signed SDK checks. No timed T13 attempt has started. First authenticate a successful baseline, collect the exact external overlay approval and register the trial. AG05 needs live consumer controls and all release decisions remain open. The SDK reviewer identity `codex-coordinator` denotes the same engineer as `coordinating-codex-engineer` throughout.

### 20 December 2026, 08:31 UTC

**SDK01–06 and SI04–05 verified for R4.** The [installation record](evidence/sdk-r4/README.md) links the signed source, separate owner trust delivery, original unsuccessful purpose-index exits, authenticated purpose replay and raw timings. [Qualification](https://github.com/hculap/Proven/actions/runs/50600716542) matched both installations with unchanged inventory. Delivery is distinct from the pending public decision.

Voting received both independent reviews and the [sealed assessment](https://github.com/hculap/Proven/actions/runs/50601356638) has started. R4 set 6 joined the ordered study on 50601679349. [First conduct batch](https://github.com/hculap/Proven/actions/runs/50601949369) passed six checks. Continue collecting at the end of each closed session. R2 scoring completed at exit 5 with missing observations. Publish R2 separately with its original attempt records and denominator notes. Keep q4 protected qualification and the independent extension prerequisites separate.

### 20 December 2026, 08:16 UTC

**Acceptance still open.** Last product subject b74b546, signed SDK R4. Earlier q2 and standalone q3 refused independent controls, per the ledger. Protected q3 (50587614219), q4 (50594270667) and q4 CLI (50594270485) continue. Inspect the raw verifier captures, preserve failure layers and require a clean protected result before T13. The R4 inventory cross-check completed on 50599705219. The signed install jobs retained their initial failed automatic purpose decisions. External review submitted under controller ebe85cfb195049490816bd39f7425a0c9d6fa3d3 on 50600716542.

Voting R4 has closed unassisted. The sealed submission and independent reference proposal are under `out/input/study/series-r4/vote`. Await the second technical decision before authorizing the untouched application in primary and replay workers. R4 benchmark sets 1 through 5 have started in the precommitted order on 50598952704, 50599029095, 50599485217, 50600508612, 50600826450. Process closed trials only. Keep the R2 ledger, technical decisions, failed trials and partial transcripts separate, finish independent conduct review, then publish the outcome with any missing evidence explicitly identified.

### 20 December 2026, 07:51 UTC

R4 is now a [signed prerelease](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.3-r4), immutable subject b74b54673819aca898c15fd008427fe68ecacf2f. I verified the public acquisition and independent [calibration](https://github.com/hculap/Proven/actions/runs/50597273675) including the witness test. The update succeeded. Two installed runs and cold timing are outstanding in 50595370600. Reconcile all observed process purposes including the diagnostic sibling before distribution qualification. Protected Q2, Q3, Q4 and the Q3 and Q4 standalone CLI work remain in progress. T13 remains unissued pending protected success and its subsequent reviews.

The hosted adjudication operator at b7d0697 built with five passing Rust tests and a usage refusal. Acquisition is under `out/input/host-release/operator-1/build`. A separate reviewer matched its 12 payload files. No four-run verdict issued. Its branch now forbids deletion and rewinds via active ruleset 30032175.

[Controller 60f3ee0](reviews/r4-study-controller.md) and [precommitment 44590b4](trials/frozen/r4-benchmark.json) preserve separate SDK studies. R4 [Voting](https://github.com/hculap/Proven/actions/runs/50598414516) has one active independent attempt. Wait for it to close without intervention. R4 [benchmark starter exercises](https://github.com/hculap/Proven/actions/runs/50597903741) include confirmed AI04 and AI05 seeded failures at the intended clauses. Await the AI10 starter verdict. No benchmark cell launched for R4. In R2, AI06-A and AI09-A reached their original deadlines after the workers lost contact. Both terminal incidents and event streams are retained. AI02-C still has its original clock. Next assemble and independently review all 30 R2 subjects. Report each version separately.

### 20 December 2026, 07:33 UTC

R3 distribution cross-check passed on 50594477615, including the independently authenticated supplement for the interrupted download. See the matrix for pins. No measured R3 study launched. R4 b74b54673819aca898c15fd008427fe68ecacf2f is the frozen candidate with the test-only proof diagnostic fix. Its preflight 50594270469 passed. Both builds on signed-release workflow 50595370600 produced the same SDK archive. Verify publication and the installed commands before freezing new studies. Keep the R2 results separate. Of its 30 cells, 27 closed sessions have independently linked observations. Three clients are still on their original clocks after their hosted workers failed. Next preserve the incidents, obtain independent review and score the entire original roster.

B15 protected Q4 50594270667 and T11–12 with validation 50594270485 are running. Q2 50582746375 and Q3 50587614119, 50587614219 use older revisions. Retain all terminal outcomes. T13 controller 65538b0 passed offline checks. Wait for successful signed calibration, protected baseline, actual frozen policy and separate technical, execution and owner review before granting any T13 session. The operator at 7a92d9a accepted a real archived strict Hello input in isolation and rejected mixed evidence. The four-input acceptance, model-free reproduction and release are outstanding. Monitor space with `df -h .`, restore cold captures by name as described below.

### 20 December 2026, 07:00 UTC

R3 signed availability and calibration were checked. The original delivery run failed. A separate cold observation [50591606024](https://github.com/hculap/Proven/actions/runs/50591606024) passed. Controller 848424d, ticket `out/input/candidates/r3/inventory.ticket`, SHA 0dc2595caa94cb51291b34379fc13e6fcf797b48176d78c5f05a977abfa7b61b, requests independent installed-input review in [50593905604](https://github.com/hculap/Proven/actions/runs/50593905604). R3 has no measured Voting attempt.

The R2 open test theorem made further changes necessary. Latest local implementation 8bba6c2 attributes test-only proof failures and extends the development check to native tests. Archived AI06-B now produces three open goals offline. The live pilot at 0f0fd69 checks both check and prove. The original Q2 standalone CLI run 50582746382 is rejected. Two T11/T12 measurements lack sufficient launch evidence. Q2 protected 50582746375 and Q3 50587614119/50587614219 use older code. Next verify actual CLONE_THREAD corroboration, review and pin the SI03 supplement, start Q4 and preflight SDK R4. Do not select or run T13 until successful protected baseline, actual signed SDK, policy and distinct reviews. T13 supplementary observer c965277 is unexercised on measured data.

R2 benchmark 30 cells issued, three still active (set1 and set4). Reconciled two AI10 replays. Preserve both genuine AI06 test failures. Acquire the last untouched observations, finish their sealed assessments, join independent reviews and score the original frozen schedule. Reversible cold files under `out/input/` are tracked in `cold.log`. From that directory restore a named folder with `python3 -IB cold.py unpack path`. No gate is closed by a rehearsal or a score from another version.

### 20 December 2026, 06:20 UTC

R2 study has dispatched the complete frozen order. All nine written receipts authenticated on 50588989639 and 50589745990. Active clients in sets 1, 4 and 9 retain the original budgets. Executable post-assessments on 50589153580 are isolated from the measured clients after an observer path fix in 6b63525. The initial failed observer evidence and G7 failure remain. Assemble all rows including empty or failed ones via 2dd91f3, then compare independently.

R3 at e51b9ba has matching signed build receipts and offline signature controls, see 50588678183. Different unsigned preflight inputs are recorded separately. Next authenticate the publication and rehearse a separate SDK starter check before the T13 clock. Capture a new frozen G7 candidate and review before any model input. Protected B15 runs 50582746375 and 50587614219 and CLI runs 50582746382 and 50587614119 are live. Only a passing qualification and an approved T13 freeze can unlock the single timed extension. Neither profile is accepted yet.

### 20 December 2026, 05:48 UTC

**R2 passed distribution replay and failed G7.** Candidate 0.1.2 is e51b9bad7c6cacba276429e62f3adff4c116e736. Fixed framework binding and name isolation on neutral controls, including negative zero for signed path captures. Never rerun or help a measured cell. Preserve the failed Voting submission and all 30 R2 observations separately.

* Q2 runs 50582746375 and 50582746382 remain live. Q3 runs 50587614219 (protected controller 6c1a0578), 50587614119 (standalone) and 50587614176 (distribution). Recheck the archived results before starting T13. The next publication requires a reviewed preflight, external plan and fresh protected tag. Repeat cold observations, purpose review, cross-check and a new independent Voting trial before awarding any G7 credit.
* Benchmark through offset 22 inclusive of the first 22 cells. Continue at zero-based offset 22 after control cd3f8552db4f0825d83fcd66ded9f23d92f29fbd. Collect sealed static and execution judgments and independent replays. Preserve unsatisfied controls. Next integrate the release decision, obtain pre-start extension approval on a passing baseline and run T13/T14.
* Latest successful R2 distribution replay 50585626697. Prior base M3 and sensitivity results stand at their own revisions. No release outcome has been granted.

### 20 December 2026, 05:23 UTC

**Acceptance still open.** Protected inventory run 50572647995 failed independent controls on the previous sources. Raw archives show both the Bazel trailer and accelerated process trace cases. Replacement 50582746375 and standalone 50582746382 at 073e25d are active. No T13 agent until authenticated B15 pass, exact scope and new approvals. Native transport still selected.

* Candidate distribution evidence replay 50585626697 follows 50585097997. Separate qualification of release mechanics, independent of application acceptance. [SDK 0.1.1](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.1-r2) first Voting attempt 50583740299 **failed G7**. The freeze and submission are final. One SDK defect reproduced on a neutral borrowed path at `out/input/rust/pathcapture-before.log`, then removed in 56983d7. Duplicate neutral test rejects wrong representations and substituted arguments. Check signed number and root behavior before another release. A new SDK needs its own fresh trial.
* Keep all benchmark sessions and the entire frozen R2 order. Active measured groups and results in `out/input/study/series-r2`. First 14 positions issued through 50585527099 at a55943f. Next offset 14 of [the frozen order](trials/frozen/benchmark.json). Authenticate each worker, collect intact captures, stage independently written mappings, obtain verification and execution review and run strict plus hidden assessments in isolated clean workers. Separate any later release series.
* Preserve q1 raw capture hashes and original GitHub archive. The local .dev extraction and incremental cache were released, with the original authenticated archive retained. To restore use `python3 -IB toolchain/dev-rattle.py bundle out/input/50554023089/dev/program.dev.tar.gz --sha256 04c141afed85f7408f673dbb187d0f2e921af70ad7c1e2f630e76cb77414976f`. Integrate operator release decisions, clean T14 and independent final audit.

### 20 December 2026, 04:59 UTC

Standalone 50571741984 failed to capture three reviewed subprocess trees under accelerated strace. Original traces and rejection results preserved. The replacement observer at 073e25d requests every execve and execveat without acceleration for reviewed threaded trials. [Standalone](https://github.com/hculap/Proven/actions/runs/50582746382), [independent B15](https://github.com/hculap/Proven/actions/runs/50582746375) and earlier B15 50572647995 running. Last complete native HTTP milestone at 96f3351.

* GitHub lost one 0.1.0 runner on 50576479496, blocking that prerelease. The replacement 0.1.1 at bd940b5 passed signed publication, update and signed calibration 50582044788. Require both clean installed runs, timing, manual review of actual launches, then independent hosted qualification.
* [Study custody](reviews/r2-study-controller.md) at 6a3ce13. Exercise the exact original snapshots on 50583168316 and 50583196107. No participants yet. Freeze separate cohorts only after isolation checks. Retain attempts, post-submission reviews and linked replays. Use the independent release checker with fresh evidence.
* Project identity for the T13 overlay now matches the parent (fd7af85). The base and extension retain separate scope IDs, references and claim sets. Freeze T13 only against a verified subject. Require external decisions before start.

### 20 December 2026, 04:38 UTC

[Signed SDK update](https://github.com/hculap/Proven/actions/runs/50580357147) at bd940b5 matched both builds. First signed installation observations [50576479496](https://github.com/hculap/Proven/actions/runs/50576479496) still require independent purpose decisions and qualification. B15 50572647995, standalone 50571741984, preflight 50579051114 running. No trial started. Base M3 at 96f3351 remains the most recent complete native HTTP milestone.

* 8a860f8 keeps fresh trial receipts separate from deterministic authority files. 52f3654 and 3447b1e guard earlier operations and imports. ae22cc0 requires write-denial evidence from every SDK operation. Run this against the next signed calibration after the matching isolation change.
* Authenticate the second published SDK, stage independent scope decisions, verify initial and updated SDK on hosted clean machines, replay archived acceptance including branch rules. Complete the grant and subject checks before the independent tasks. Compose and validate the native and public decisions with separate outcomes.

### 20 December 2026, 04:20 UTC

Signed SDK 0.1.0 delivery confirmed by [50579043863](https://github.com/hculap/Proven/actions/runs/50579043863). Cross-checked the 22 control and measurement messages, 369 archived files and real check invocation at bc2446d. Isolated CLI/MCP rehearsal only. No assessed submission. The 0.1.1 [preflight](https://github.com/hculap/Proven/actions/runs/50579051114) is active on bd940b5. Existing CLI and B15 jobs 50571741984, 50572647995 continue.

* New frozen study harness and [assignment rules](trials/experiment.md) at 9c8af4a, [general observer](operator/general.md) at a3e80c3, [language guide](sdk/USER-GUIDE.md) at d2220c1. Static audit of all four unmodified starters passed after the property-order fix. Preliminary review found a missing early predecessor guard for two additive projects. Integrate and exercise it before execution. Preserve independent final reviews.
* [Candidate replay](../release/QUALIFICATION.md) source 264df13. Validate the first release once 50576479496 finishes, inspect and sign the updated candidate with external pins and purpose evidence, acquire successful reviewed B15, issue separate T13 freeze for review. Then launch the independent runs and compare both clean replays before the release decision. Native M3 remains at 96f3351.

### 20 December 2026, 04:04 UTC

[First signed candidate](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.0-r1) at 15bcc55 published with matching builds, pinned signature and independent receipt. The [sensitivity experiment](https://github.com/hculap/Proven/actions/runs/50574739263) at 73ef8e3 passed replay. Standalone CLI 50571741984, B15 50572647995, installed 50574739246 and signed workflow 50576479496 still need final assessment.

* The unmeasured client calibration at ec0bbfd (50578010027) succeeded after recording a missing tool-host failure (50577653378). No T13, G7 or benchmark attempt yet. The four supplied apps at 85d6a44 have real development diagnostics and MIR. AI04 exposes only the two least-bound obligations, AI05 the intended equality witness. Briefs staged at 62444b2, authorization pending.
* Candidate correction 2b6631d canonicalizes claim order, with duplicate refusal unchanged. Recheck real generated projections, review and package public language guide, update SDK semver, launch signed update after release preflight. Collect launch-purpose reviews, inspect T11–12 and acquire the independent B15 prerequisites. Freeze scopes, run agents, independently adjudicate and replay, then link and verify all gates. No gate upgrade from calibrations.

### 20 December 2026, 03:44 UTC

[MCP](https://github.com/hculap/Proven/actions/runs/50572592275) at ead050a and [installed operator](https://github.com/hculap/Proven/actions/runs/50575197787) at 398b8ff succeeded on their preflight snapshots. Native HTTP at 96f3351 remains the accepted M3 baseline. The first signed SDK candidate is under [review](https://github.com/hculap/Proven/actions/runs/50576479496) at 15bcc55. Qualification only. No signed acceptance or trial verdict yet.

* External check acquisition fd9574a, T13 grant control f0690f0. Check B15 50572647995 and standalone CLI 50571741984, sensitivity 50574739263 and attention to installed timing 50574739246. Earlier installed run 50572374495 reached separate launch-purpose review. Evaluate all results and preserve failures.
* Working on independent benchmark starters, authenticated published SDK import and metered client. Local diagnostics use a typed-only projection for QEMU under `out/input/study/diagnose`, without TCP dependencies. The full hosted application always requires independent verification and execution. QEMU coverage is incomplete.
* Before a second tag, address developmental access to the state preservation input, review the candidate results, verify the new per-file registry notice mappings and update the CLI version and lock. Start measured sessions only after preconditions, policy, approvals and physical isolation. All three studies are unstarted.

### 20 December 2026, 03:26 UTC

Hosted rehearsal [50574872097](https://github.com/hculap/Proven/actions/runs/50574872097) at 3cfc7b4 succeeded using SDK from bcb6623. Observed all eight CLI and MCP exchanges through a fresh GitHub runner. The unmeasured calibration and the inert T13 scope tests leave all trials pending. M0–M3 is still the latest accepted base milestone.

* Running B15 controller 50572647995, standalone 50571741984, sensitivity 50574739263, MCP 50572592275, SDK 50574739246 and operator 50575197787. See matrix for earlier failures and exact material locations.
* Next bind hosted qualification to policy, reconcile refused attempts in both observers, build benchmark starters and run the review step for T13 admission. Freeze independent briefs, isolated projects, SDK, measurement policy and approvals before starting each applicable trial. Public signed installation and clean replay still required.

### 20 December 2026, 02:54 UTC

Base M0–M3 remains the last reviewed native milestone at 96f3351. M4 has a working external refusal. GitHub [ruleset 30019232](https://github.com/hculap/Proven/rules/30019232) requires the Actions check on main. [Inert self-approval](https://github.com/hculap/Proven/actions/runs/50572591868) rejected the commit before checkout and published failure. See the ledger for the preceding URL normalization failure and independent gate observations. No release decision yet.

* Running [B15 qualification](https://github.com/hculap/Proven/actions/runs/50572647995) with subject `56e9dc3f4de69cd6395b61840df5b816b8b9e1e7`, external controller `b4fdb25247a99f35fa53a520228e08bef26dbf54`. Local admission, canonical check link and retained T01–02 tests passed. Standalone [CLI](https://github.com/hculap/Proven/actions/runs/50571741984), [negative controls](https://github.com/hculap/Proven/actions/runs/50571631514), [MCP](https://github.com/hculap/Proven/actions/runs/50572592275) and [unsigned installed SDK](https://github.com/hculap/Proven/actions/runs/50572374495) are calibration runs. Inspect each raw result and replay successes before promotion.
* Next integrate the installed operator and authenticated distribution, T13 preapproval and independent measurement harness. Require pre-trial success and review at the actual frozen inputs. No T13, Voting or benchmark attempt has started. The recorded Claude Code demonstration exhausted the planned demonstration work. Do not spend again.

### 20 December 2026, 02:23 UTC

[Unsigned split preflight](https://github.com/hculap/Proven/actions/runs/50568272083) completed its assembly and unpack stage. Checked public samples matched the complete installed tree. Both [client observations](observations/ag03-50568272083) demonstrate skill discovery and real use of the creation guide. One billed Claude Code call reported US$0.000654815 against the authorized US$1 total, with an invocation limit of US$0.50. The offline checks used no credentials. These demonstrations have no benchmark role.

* Running [MCP qualification](https://github.com/hculap/Proven/actions/runs/50569549198) at 391ff76 and [installation and timing](https://github.com/hculap/Proven/actions/runs/50569900505) at dda32d3 alongside previous CLI, installation and sensitivity jobs. Compare negative reasons and preserve installation modes for independent audit.
* Active work is the B15 trusted admission controller, including independent T01–T03 evidence, PR policy and GitHub enforcement. The two profiles first separated at 155e3b1. Last fully replayed base HTTP result remains 96f3351. No release or measured trial yet.

### 20 December 2026, 02:14 UTC

Current pilot 38459761c2bf0295fb66a8717e3517d707e82b2c. Two CLI attempts failed safely. The first detected a missing execute bit at publication, the second proved and served the earlier M3 ELF, then rejected the counter-variant signature after both checked Rattle test targets passed. The [ledger](REQUIREMENTS-MATRIX.md) lists both failures and fixes. Two unsigned SDK preflights assembled the checked compiler, rejected a substituted compiler and created starters. Archive sizes exceed the individual release-asset limit. Verify the rejoined archive before extracting any part.

* Running [CLI pilot three](https://github.com/hculap/Proven/actions/runs/50569141981), [sensitivity](https://github.com/hculap/Proven/actions/runs/50567660145), [sensitivity repeat](https://github.com/hculap/Proven/actions/runs/50568272073) and [split SDK plus installed client](https://github.com/hculap/Proven/actions/runs/50568272083). Recheck the archives, classifications, observed processes and reports. The latest base verification remains 96f3351.
* Next, drive both independent MCP clients and demonstrate installed skills using only public material. Implement trusted external acceptance, the actual GitHub check and release signing and review the trials' isolated execution channel. No T13, G7 vote, G8 benchmark or T14 started. No release or owner sign-off inferred from these technical calibrations.

### 20 December 2026, 01:43 UTC

Current implementation `2c550594798ad4f1b746d27728b65fe41a6c403d`. HTTP replay on the native base and unrelated Echo and Hello checks passed at `96f3351`. Production ELF `b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3`. Further [history replay](https://github.com/hculap/Proven/actions/runs/50564500617) at `9116aeb` and [development diagnostics](https://github.com/hculap/Proven/actions/runs/50563089658) passed. Full artifact locations and limitations are in the ledger. Compressed originals are retained for these runs. Use `python3 -IB toolchain/cycle/measurement.py --help` for fresh extractions.

* In progress on separate free runners are [CLI calibration](https://github.com/hculap/Proven/actions/runs/50565748233) and [unsigned SDK preflight](https://github.com/hculap/Proven/actions/runs/50566276243). Neither is a release verdict.
* Next, inspect CLI receipts, classifications and report schema. Run the separate protected diagnostic pilots, generality controls, installed edit and failed-proof controls and MCP parity. Require the reviewed application check on GitHub and test refusal against the independent base. Secure owner permission for the T13 baseline and review the new bindings separately. No independent measured trial has started.
* No model demonstration has used the authorized billing cap. Signing, independent installation and update, benchmarks and reproduction remain open.

### 20 December 2026, 01:20 UTC

* The previous independently replayed M3 baseline remains at `38bebf5`. Later G7 changes to dispatch require a fresh linked check. Developer checks passed for the two unrelated extensions and for the independent history reader. See the [ledger](REQUIREMENTS-MATRIX.md) for two wire failures and corrections at `96f3351`. Recheck [base](https://github.com/hculap/Proven/actions/runs/50563656222), [samples](https://github.com/hculap/Proven/actions/runs/50563656115) and [dev diagnostics](https://github.com/hculap/Proven/actions/runs/50563089658). Preserve every failure log.
* M4 in progress. Rust proof driver, review registry, locks, diagnostics and CLI dispatch under construction. Finish test, mutation and assessment delivery, compile with the report module, then exercise in the isolated guest with pin checks. G7 hosted history, B15, T13, T14, release package and G8–G9 pending. No timed trial or paid model call has started.

### 20 December 2026, 00:52 UTC

* M3 passed. The [ledger](REQUIREMENTS-MATRIX.md) records the verified production, counter and pressure ELFs and tests. The Rust action reader reproduced all three receipts. The counter result covers the wire portion of T08. M-BIND and M-GUARD remain acceptance requirements.
* [Development calibration](https://github.com/hculap/Proven/actions/runs/50560709832) at `98b24cd` is active. Inspect classifications and calibrate against actual raw logs. Assemble the common Rust CLI and MCP controller, external baseline, reports and refusal suites. Keep previous runs separate from acceptance on new inputs.
* G7 integration changes the program and requires a fresh proof and wire run. The updated dispatcher and selectors, general-v1 typed argument handling, Hello and Echo examples are in progress. No extension, Voting or benchmark trial has started. Before each, lock the required reviewed materials, policy, environment and budgets.

### 20 December 2026, 00:38 UTC

* Native [pilot](https://github.com/hculap/Proven/actions/runs/50558744811) at `15c5ac1` passed the production proof, T02, checked unit suites, T04, production T05 and T09. Local offline Rust audit reproduces its exact receipts. A later run at `6b4b72b` reached the first instrumented preflight and rejected a relative Bazel path. [Rerun](https://github.com/hculap/Proven/actions/runs/50560254864) at `38bebf5` is running with a corrected absolute path and digest check. Inspect both variants and complete T04–09. M-BIND and M-GUARD must also run on the bound assembly.
* The [controller exercise](https://github.com/hculap/Proven/actions/runs/50559339909) passed. See the [independent review](reviews/checker-verification.md) for missing consumer evidence. Integrate the Rust driver, complete general profile and checked selectors, policy, reports and interfaces. Suspend measured trials until their baselines and protections are established. Release status remains unaccepted.

### 20 December 2026, 00:22 UTC

* M3 pilot [50558744811](https://github.com/hculap/Proven/actions/runs/50558744811) at `15c5ac1` is running. It links the application and runtime and checks the linked actions with [the Rust auditor](../tools/proven/src/action/README.md) at `d6eedeb`. Recheck output and correct any failures before testing the pressure and counter copies and completing the independent T04–09 suite. Keep input checks and executable identity for all three variants.
* The native acceptance controller is ready for its isolated hosted check. Generality application bindings, independent checker review and the SDK build driver are underway. Keep business formulas frozen and report separately. Formal G7–G9 checks remain open, including all measured sessions.
* After wire acceptance, integrate the actual product CLI, strict controls and reports. Hold T13 and Voting until their separate approved prerequisites and independent sandboxes are complete.

### 20 December 2026, 00:09 UTC

* M2 in progress. Protected catalogues and typed generator are in
  `tools/proven/src/{manifest,generation}`. The first 103 parser and assembly
  controls passed, complete T02 still open. Native proof diagnostics for
  the generated caller are queued after the runtime tests. Fix any open
  goals, run full B08–09 verification and T02, then connect B10–B12.
* No hosted jobs running. Linked two-crate success and malformed proof
  failure at [50556451951](https://github.com/hculap/Proven/actions/runs/50556451951)
  supply genuine inputs for Rust replays. The SDK resolution-only job
  [50556452042](https://github.com/hculap/Proven/actions/runs/50556452042)
  passed with the revised lock. Rebuild and install the full SDK later.
* Native acceptance checker at `20fba450a6ca98df2703015e5ff583c78a00befc`
  passed its whole-program proof and engineering tests. The
  [replay command and evidence](REQUIREMENTS-MATRIX.md) identify 178 cases.
  Its Rust controller and independent review remain open. No original
  or additional gate has a complete release verdict yet.
* The owner approved [intent](reviews/owner-decisions.md) for all listed
  applications and benchmark briefs. This leaves approval of the concrete
  overlay and technical reviews separate. The owner authorized up to US$1
  total for a Claude Code demonstration using only public instructions and
  a disposable project. At this checkpoint there had been no billed demonstration. See the 02:23 UTC observation.

### Estimate after M1

The M1 binary with dependencies took 445.98 s and the unchanged rebuild took 10.07 s. A rejected mutation took 9.10 s. Initial and repeated developer diagnoses took 6.35 and 5.83 s. Sampled resident memory peaked at 1,061,408 KiB across those five commands (200 ms process-group samples, possible shared-page double counting). See `out/input/50554364778/review/evidence/m1/{app/build,faulty/build,repeat/build,first,warm}.metrics.json`. The initial proof needed no repair. The separate link probe took 16.29 s with the authenticated upstream cache retained. Use those observations to budget roughly 30–120 s per small warm proof and control pair including analysis and evidence. Allow 10–30 min per fresh hosted iteration including setup and a cold upstream build. These are engineering estimates, not measured SDK latencies. Retain the PRD §13 remaining original estimate of 12–25 sequential person-days given the outstanding integration and proof obligations, with separate allowances for G7–G9 including at least 30 benchmark sessions. Bootstrap time is separate. Parallel work and agent time are not directly comparable to person-days.

### Decisions and checks

* The detached `out/upstream` checkout matches the pin and is clean. This ARM host rejected local bootstrap with HOST_ARCH and exit 6. The owner selected free GitHub runners. Their x86 VMs meet the instruction-set checks but have less memory than the planning target. Disposable swap supports std name resolution. See the [toolchain guide](../toolchain/README.md).
* The external module lock and analyzer passed. [50526937409](https://github.com/hculap/Proven/actions/runs/50526937409) at `6ec4164c2a198dff3ffa6c3a9a310e7dcae38950` passed measured guest qualification, the two 18-test checker self-tests and notice collection. Look under `out/input/50526937409/`. The initial notice scratch resolution and missing guest command alternatives are fixed. The [directory-action calibration](https://github.com/hculap/Proven/actions/runs/50528036109) passed on `d8963913299b344f576621e598b5f673d278c217`. The AWS and Azure hosts have different kernel and image hashes under the same hosted image version. Record the actual digest of every guest. The independent T12 transcript validator passed its seven local checker tests. None of these exercises the actual application.
* An earlier successful **preflight only** is `bede780b58f1b74327e5ea50feae4cd39dcda0fb`, [50529044405](https://github.com/hculap/Proven/actions/runs/50529044405). Two real disk hits were rejected as execution evidence. The 45 checker tests and the nine-file [trust input list](ASSUMPTIONS.md) passed. The measured guest image matched the previous AWS machine. The independent first job has now completed.
* `out/input/progress-50527820481/first/` has the first measured release-mode AnTT build, the bootstrap backend check, and the complete contiguous job list. This proof assumes the stated AnTT native extensions for numbers, characters and strings and the trusted reference frontend. See `proof.log`.
* Rechecked all 2,679 MIR digests. The upstream filter on 146 skip records produces the pinned 55 paths. The 11 stage 1 uncompiled instances are reported as 10 unique paths by the stage 0 script, exactly as pinned. They can overflow if reached. The stage 1 assembly check relied on this worker’s own AnTT cache after starting with no cache. This is bootstrap trust, separate from the application build.
* The [technical review](reviews/wire-technical.md) led to stricter deadline and state checks. The [owner decisions](reviews/owner-decisions.md) cover the model, timeout scope, edge cases and MIT distribution. An extension overlay still needs separate approval.
* Branch protection on the default branch initially returned HTTP 404. The account reports admin permission. Apply and verify the external mandatory check at B15.

## Next checks

1. Finish B07 canonical IR, source mapping, project-scoped contracts and closed manifest validation, then B08 validator and B09 proof-bound dispatcher. Use native hosted verdicts for the M2 caller. Keep the M1 source and detached archive pin immutable.
2. Integrate B10–B12 with the linked runtime, run raw HTTP and OpenAPI checks against the published executable, then complete B13–B18. Keep separate original P0 and G7–G9 results and separate base, trial and replay records.
3. For every new trial, verify the approved inputs, chain of custody and enrollment conditions before starting a fresh independent conversation. The compiler lock attestation at `7d227fe` passed isolated verification. SDK signatures and real installation still need testing.

## Approved SDK expansion

[Scope and decision](reviews/sdk-decision.md) add mandatory SDK01–SDK06 and
G7 alongside the original verdict. The [ledger](REQUIREMENTS-MATRIX.md)
lists the extra criteria and separate trial. Rust nightly-2026-08-15 is
installed privately under `out/input/rust/` for local host-side work.
`tools.log` records this ARM installation. Only compatible x86 guests can
supply native Rattle acceptance evidence. The offline SDK input experiment
at `2243289b11878700a762cd6e885dd1fef0b302eb` is [50545098895](https://github.com/hculap/Proven/actions/runs/50545098895).
This measures dependency relocation, prior to packaging.

### Checkpoint at 22:34 UTC

* Both stage 1 binary digests and generated input manifests agree. See
  `out/input/progress-{50523829763,50527820481}/`. Require a completed
  workflow, artifact verification, reviewed compiler lock and B01 program
  checks before downstream builds. Neither stage 1 nor stage 2 is the accepted compiler.
* [50547322607](https://github.com/hculap/Proven/actions/runs/50547322607)
  passed the relocated input analysis including a real bundled C compiler
  and LLVM utilities. [50547872276](https://github.com/hculap/Proven/actions/runs/50547872276)
  passed the task-scoped operator process observer preflight. The general
  schema corpus, SDK probes and CI tamper corpus have only harness results.
* [50547913904](https://github.com/hculap/Proven/actions/runs/50547913904)
  rejected the writable test scratch location. Moved scratch out of the
  read-only repository, reran the local isolated checks, and launched
  [50548198513](https://github.com/hculap/Proven/actions/runs/50548198513).
  The corrected workflow passed at `55c737724096867e90f2adbba85abc49a44e2860`. It resolved all repository files offline, inventoried notices and ran 80 harness checks. No application credit.
* The independent controller review led to the graph, cache output, library
  edge and seal checks through `b61d78ec65d9bbd4a1e932dd66c99869ba196117`.
  These need actual Rattle executions. The ARM developer checker built
  successfully. A pure mathematical G7 draft is undergoing review for Rattle
  compatibility. No use of developer results as program evidence.
* At this checkpoint the initial SDK addendum alone was approved. See the later expanded decision below.

### Checkpoint at 22:51 UTC

* The independent bootstrap reached the upstream stage 4–5 comparison and
  [compiler lock](../toolchain/compiler.lock.json). SHA-256
  `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`
  is the **compiler**. This bootstrap provides no theorem about the compiler itself.
  Check the second compiler when its job finishes. Verify cat and external
  first, then TCP and proof diagnostics in the M0 run above.
* [50548942522](https://github.com/hculap/Proven/actions/runs/50548942522)
  exercised interpreter detection, after correcting the prefix of a renamed
  fixture in the isolated guest. [50549272475](https://github.com/hculap/Proven/actions/runs/50549272475)
  repeated the fixture observation. Seven local detached archive checks passed in
  `out/input/replay-checks/offline.log`.
  The Rust measurement library passed seven local tests including tampering.
  These are operator and harness checks. The SDK still requires a genuine
  archived release and installed application.
* The approved G7 mathematical draft is undergoing an independent review
  of historical extension, schema and signed value semantics. Separate
  application and executable evidence remains mandatory.

### Checkpoint at 23:11 UTC

* The owner approved the newer SDK addendum with G8 and G9, recorded
  at `42f49d7` with [input hashes](addendum-inputs.sha256) and individual
  [requirements](REQUIREMENTS-MATRIX.md). Retain separate P0, SDK, G7,
  G8 and G9 outcomes. The [operation intent](reviews/intent-v1.md) at
  `5a6e00d` is before the owner. Its [technical review](reviews/intent-technical.md)
  identifies profile, boundary and measurement issues. Keep eligibility,
  Voting and benchmark solutions out of measured instructions. The prior
  owner decision still covers the original Inventory.
* [50550329846](https://github.com/hculap/Proven/actions/runs/50550329846)
  passed all seven Rust tests after the linker fix. In the
  [compiler experiment](https://github.com/hculap/Proven/actions/runs/50550584193)
  at `078ac6e43040ab4183f85c2f5946b152d1d80a09` the real compiler was
  accepted, substitution rejected and the clean relocated external binary
  built, passed the action audit and ran. The full recorded build took
  496.647 s in the guest. The SDK is still in development.
* The Rattle-only external ELF and verdict share SHA-256
  `c81fd9cb0a5499d12c8022eab1e427517d3e00974e5ee6ce4c596818bdbb7533`.
  See `out/input/50550584193/sdk/program/`. Replayed the complete source
  and action check from that archive with both the Python operator and
  [Rust implementation](../tools/proven/src/action/README.md) at `c7ee76a`.
  Current scope is a single crate that uses std. A separate library graph
  and actual project dependencies still require checks.
* [General dispatch](../framework/GENERALITY.md) at `88d5cd0` passed a
  developer AnTT recheck without cache, 462 declarations and zero holes.
  Controls and a distinct importer were reviewed. Application binding
  and all G7 executable checks remain open. Mathematical work on AIV
  acceptance and distribution preparation are separate.
* The developer diagnostics adapter and trusted recheck controller at
  `1ee7091` and `e38db36` are waiting for M0. Local parser and archive
  self-tests passed. No emulation counts as native acceptance. Hold full
  compiler-dependent work until qualification. Recheck the second compiler,
  M0 pairings and actual failed goal as the jobs finish. If successful,
  capture the library and run the independent application-free warm check
  before using any development cache. Continue B04 through B06.
