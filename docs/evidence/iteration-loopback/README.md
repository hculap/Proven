# Isolated Bazel server experiment

The [independent review](REPORT.md) and [machine record](replay.json) cover only the first engineering run. It used the original pinned compiler with an unsigned SDK, a fixed sequence of peer commands and an external observer. Cold and changed program actions are reconstructed from the execution logs. The fresh runtime from the first compilation remains a separately identified dependency on the second build. The active application outputs are retired between builds. Do not count this as an installed watcher, a full iteration measurement or a release.

## Replay of run 50881013770

Use a complete local Git history, Python 3, zstd, unzip and access to the [original artifact](https://github.com/hculap/Proven/actions/runs/50881013770/artifacts/17473141020). Only the compressed tar member is copied out of the platform archive. Do not execute files in the capture.

```bash
set -euo pipefail
export D="$(mktemp -d)"
api=repos/hculap/Proven/actions
gh api "$api/runs/50881013770" >"$D/run.json"
gh api "$api/runs/50881013770/artifacts" >"$D/artifacts.json"
gh api "$api/artifacts/17473141020/zip" >"$D/rehearsal-loopback.zip"
echo "79dfd07cbae66bc6bc6b067af99433b7c38eb022a33cbc44845b4711944f648f  $D/rehearsal-loopback.zip" | sha256sum --strict -c -
unzip -p "$D/rehearsal-loopback.zip" iteration.tar.zst >"$D/rehearsal-loopback.tar.zst"
d=docs/evidence/iteration-loopback
python3 -IBS "$d/replay.py" "$D" "$PWD" | cmp - "$d/replay.json"
python3 -IBS "$d/test_transition.py" -v
python3 -IBS "$d/test_replay.py" --capture "$D" -v
```

The coordinator repeated this on the preserved capture. Machine record SHA-256 `a0e0502016f192fb902e18e07b3bb93af0b9748cc9b03d2e32f73257f6420937` matched. Six transition tests and eight capture checks passed. The local repeat log `initial/loopback-replay-03.log` under the R10 evidence root hashes to `9078bea0b0776c066c6e82c74745a333038ef7c1fc016b172221f4f5e78c7617`.

## Separate four-view study

[Attempt 50883779308](https://github.com/hculap/Proven/actions/runs/50883779308) at `c408960bacdd959069c4eda28a85948f99d5a379` stopped before the baseline application build. Artifact `17474033636` ZIP SHA-256 `f0ca2fdb6cdbc1a52ae6f67faa80c978fe4097114d55acb63a0b1f332053c296` contains `iteration.tar.zst` SHA-256 `281dba148b6927d68a8237395c0571692b4ac283f0c195f27c7544bf7ba6d296`. The earlier combined build and this new dedicated restore use different Bazel targets. The latter explicitly requests checked Linux logic. Its `evidence/result/upstream/spawns.json` records 49 library rows, two logic checks, four declarations and one bootstrap genrule. The reader incorrectly required a total of 49 rows. The peer closed on incomplete input when the observer stopped.

The replacement in `7850cf36d55ef3baba6381570c145f255694b7a8` requires the complete set of 56 unique target and mnemonic pairs with successful disk hits only. It replayed the saved restore and rejected wrong labels, non-cache actions, missing or duplicate rows and failed actions. See `toolchain/iteration/loopback/test_protocol.py`. No change was made to the original capture or the expected application proofs.

[Attempt 50886213690](https://github.com/hculap/Proven/actions/runs/50886213690) reached two correct publications and then failed in the generation observer. The negative case edits the greeting back before opening its proof. The guard compared it against the intervening greeting. See `generate-broken/files.json` and both preceding inventories under `iteration/evidence/result`. Original artifact `17475161565` ZIP SHA-256 `f936e222baac341d2c339ce41f435d5828997f292ca17875fe4e9d5a2aeb50c1` contains tar SHA-256 `ff3407fc86785832ea73fb6609f846d413bf781e7457891a353a8c1fc6ad4814`. The correction pins the entire negative inventory against the baseline and the exact generated open proof independently present in the installed capture [50883023610](../iteration-resident/updated.json).

[Run 50887364389](https://github.com/hculap/Proven/actions/runs/50887364389) at `8c427a90a3bfb5e8841838a72dc4f2a0f477d3a3` completed all ten peer commands. Artifact `17475777139` ZIP SHA-256 `c4a91a9719ed56503616ec93c5228240d4089ccd030cf17c7373f893d51ee157` contains tar SHA-256 `074a90e3d2d7a2cdc0633a5adb67132fdd11f4fdc738f3251bf442e7e698107b`. Under `iteration/evidence/result` the four `receipt.json` files reconcile with `findings.json` SHA-256 `3364647f09f7325cefe42c23e405d1da5ecc72adb69268cdf26f323654848ddd`. The times below use the external generation and build command records, with independent monotonic intervals from save to the end of the observation. They exclude server startup and responses. The initial interval also includes a separate upstream restore.

| View | CLI generation (s) | Analysis (s) | Bazel build (s) | From save (s) |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 6.979824419 | 20.341112669 | 40.364695599 | 72.062331615 |
| Edited | 6.979255530 | 0.916412001 | 9.770506856 | 17.922848385 |
| Broken | 6.828725578 | 0.823520917 | 4.312985080 | 12.128732848 |
| Repair | 6.828753220 | 0.766695214 | 8.345002273 | 16.245350977 |

The three publications have equal verdict and binary SHA-256 within each build. Baseline and repair produced `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f`. The intervening edit produced `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. Both theorem producers rejected the proof hole. No verdict or publish action ran for the refusal. These are engineering runs only. Every warm elapsed time exceeds the endpoint limit even before HTTP.

Recheck the application graph, process diagnostics and measured spawns inside an isolated checkout with the authenticated capture mounted read-only. Point `PROVEN_RETAINED_CAPTURE` to the extracted `iteration/evidence/result`. Run from `tools/proven` using the locked toolchain. This replay exercises the action reader. It does not invoke any captured program or confer release authority.

```bash
cargo test --locked --offline --lib action::linked::resident::tests:: -- --ignored --nocapture --test-threads=1
```

The coordinator's ARM reader replay passed both tests. Full local log SHA-256 `6013d8e0308307fee8e1d5134b6cbbe59087e3f5f26bf484f2a669f1deb01db8` is stored as `rust/reports/rt-origin-02.log` under the R10 evidence root.

## Sealed installation and four actual views

[Run 50890217734](https://github.com/hculap/Proven/actions/runs/50890217734) job 157084245737 at `2351dea5a1a1dcf5ce95482341926c1cf22c801c` used the unsigned distribution from [run 50886952420](https://github.com/hculap/Proven/actions/runs/50886952420), revision `81afd0439245150df060b26ec0698d33f8293041`. Original artifact 17476739462 ZIP SHA-256 `89fb7a9a05cb3860eab25f225ecbe6ce5ca5a34689252d6c3d84ba94b5de923b` contains `rehearsal-loopback.tar.zst` SHA-256 `84d5ffd3d8ed255780f69e18b7275587cd0861be003c6b9995e34817dd0c338a`. All measurements below are from `iteration/evidence`. The observer retained the initial full installation measurement separately. `lease-review.json` SHA-256 `87c306eaff6ac046f8e9bc884492afb7e34f0ecf53d2bb4e934c410373c7d83d` records 7.950909790 seconds and the process-bound measurement digest.

The following seconds are `elapsedNs` divided by one billion from `result/{generate-VIEW,VIEW-graph,VIEW}/command.json` and `result/VIEW/receipt.json` respectively. `result/findings.json` SHA-256 `cd1df761876a7a04d2e9572502fe05dad5f1ae22512c836c2fc04aa93a7cc3e5` contains the observed sequence. These windows omit deployment and HTTP. The independent Python operator drove Bazel. This is separate from the subsequent product integration.

| View | CLI generation | Analysis | Bazel build | From save |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 1.115801768 | 27.661670645 | 41.304824516 | 75.302169458 |
| Edited | 1.165977030 | 1.220621572 | 12.497854018 | 15.286940649 |
| Broken | 1.165884064 | 0.921568572 | 5.978372995 | 8.306144088 |
| Repair | 1.115554004 | 0.919432111 | 12.371889239 | 14.811186502 |

The baseline and repair executable SHA-256 is `eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f`. The changed executable is `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. The failed edit produced no publication and a proof-hole diagnostic at `app/proofs/Lib.antt:9:41`. Every change exceeds LAT01 before the service starts.

## Native peer integration

At `52f13a007ec652c174cc8e014592fe7aa18ae0f4` the installed Rust client uses a separate guest profile selected by an explicit operator plan. The native peer under `tools/proven/src/engine/peer` is the only Bazel launcher in this profile. It limits clients to one graph, one dedicated upstream restore and a program build, then a graph and program pair per subsequent edit. Each command names its predecessor's SHA-256 and binds the live observer, client, peer, JVM, listener, approved input map and the raw stdout, stderr, BEP and query or execution log. A read-only challenge retrieves the committed count and last command digest from the same live peer. A digest on a file alone cannot authorize a build. On admission, both ends check the live identities, SDK custody and current inputs. Concurrent access and partial sequences are errors.

[Workspace](../../../tools/proven/src/engine/iteration.rs) retires the whole prior application output directory and action index, copies the measured SDK-only index, and stages the current sources. [Replay](../../../tools/proven/src/engine/iteration/replay.rs) verifies previous views in order, even a rejected one. The cold runtime is re-established from six actual producers and their dependencies. [The command audit](../../../tools/proven/src/action/linked/persistent.rs) checks the fresh application rows, event chronology and copied product bytes. Only successful current evidence can reach the original checked publication path. This experimental profile explicitly excludes release credit.

From `tools/proven` in the pinned development environment, set `PROVEN_RETAINED_CAPTURE` to the authenticated `iteration/evidence/result` above and use a disposable temporary directory.

```bash
cargo test --locked --offline --lib engine::iteration::tests::hosted -- --ignored --nocapture
cargo test --locked --offline --all-targets -- --test-threads=2
cargo clippy --locked --offline --all-targets -- -D warnings
```

The offline hosted-capture test passed on ARM64. It checked the actual BEPs, graphs, 56 upstream restores, the control spawns, both publications, rejection, repair and wrong inputs. The test substitutes process identities and clock envelopes only to exercise these data readers. It does not exercise IPC, namespace isolation or an installed client. Local log `rust/reports/rt-peer-raw-01.log` SHA-256 `e9815a73bd40bc5ee30e5e33ec98fdbb5f8242f7147efb8b62bd90dff4e89a33`. The earlier complete default test log `rust/reports/combined-03.log` recorded 170 passes, 45 ignored and no failures before adding that capture test. The Clippy log `rust/reports/combined-clippy-02.log` hashes to `c2a0558bf8cda8e88daae378465e4d04a44256867791e62b9bdbb57a9f19480e`. The separate installed protocol run is required.

## Installed Rust peer measurements

[Run 50898946730](https://github.com/hculap/Proven/actions/runs/50898946730/job/157114130467) exercised the installed Rust client and native peer at `2cd1c4522c92f5370afa245bf23267323827871f`. It used the [unsigned SDK](https://github.com/hculap/Proven/actions/runs/50894959165/job/157100493186) at `a30007a53a1bb7b4430ced5825f6213518ef7db2` with CLI SHA-256 `0c774b9ec7e13974e493304f799b9cb1b04d26c5cc4d49628e699a29286f7364` and the original compiler. The [machine breakdown](installed.json) binds all four strict prove calls. The [reader](installed.py) checks the transport and inventory pins, request chain, individual raw files, upstream restores, sandboxed actions, receipt stages, both verdict and publication bytes, the private copy and absence of a published result on rejection.

| Hello view | External seconds | Graph seconds | Program seconds | CLI seconds outside the peer calls | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| First | 110.395967 | 25.219445 | 38.570203 | 42.260687 | PROVED |
| Edited | 19.887877 | 0.889644 | 13.586214 | 5.411839 | PROVED |
| Broken | 11.087996 | 0.785334 | 5.976507 | 4.325966 | REJECTED |
| Repaired | 20.111170 | 0.687222 | 13.214163 | 6.209568 | PROVED |

Seconds are rounded from the recorded monotonic nanoseconds. The last duration column uses the CLI interval less the nested command durations, including a separate 4.345405-second upstream command on the first invocation. The externally measured column also includes the time between saving and starting the client. The graph is queried for every input. All 56 initial upstream entries were measured disk-cache restores. Runtime actions ran in the first program. Application actions ran for every view. Both current theorems rejected the bad proof. No signed release decision, business-domain measurement, live reload or LAT credit follows from these figures.

To repeat, use a private directory `STORE` with one subdirectory per run from `PINS`. Save the original Actions API responses as `run.json` and `artifacts.json`. Download the pinned artifact into `rehearsal-loopback.zip`, verify its digest against the reader, and extract the single `iteration.tar.zst` member into `rehearsal-loopback/` with a data-only tar reader. The reader needs no executable from the capture.

```bash
reader=docs/evidence/iteration-loopback
python3 -IBS "$reader/installed.py" "$STORE" | cmp - "$reader/installed.json"
```

The first two local projections of this capture agreed, with SHA-256 `44769f3c581e9fcfc1d0fe689c63f2cdc5f6c3d789cab9893f309f5966c8b874` after including the private publications.

## History reader commissioning

The first installed receipt shows why the SDK has to account for its own audit time. Commit `0084d049d8b9586b1c4e8e6454a2403b117edf57` introduces a private byte snapshot within one history read. The first read checks the expected digest. A later use requires the same role and digest and an exact byte comparison of a direct current file. A loaded graph may only supply the parsed plan if the complete graph bytes, SDK and runtime context, application build file, source roster and session match. Each command must still have its own current source digest and observed spawns. Large captures use the existing disk reader.

The [local ARM comparison](history-arm.json), SHA-256 `532c9c01d8ed4263627e08860230e3c00da5c7970562002972f30d5d24978ba7`, replays data from [50898946730](https://github.com/hculap/Proven/actions/runs/50898946730) in alternating process order. The median of process medians for the edited frame fell from 486.814 ms to 127.561 ms, excluding initial hashing. Peak test process RSS increased from 34,540 to 98,244 KiB. Preserve the local study in `r10/history-study` under inventory `50a57e1195fbad4739880d7451bd5715ae3fda7759801e48549b47209f380657`. Its `tamper-v3.err` includes 21 refused mutations. This comparison measures a part of CLI verification on another architecture.

The integrated offline tests in `r10/rust/reports` used the pinned Rust nightly, isolated read-only checkout and locked dependencies. The all-target test log `history-v3-test-01.log` records 181 passes, 46 ignored tests and no failures (SHA-256 `02a163c3ff3507fab74a11d705c84bee046d0e836e6472c56db4e6993860c644`). The separate, explicitly enabled hosted-input test using [50890217734](https://github.com/hculap/Proven/actions/runs/50890217734) passed in `rt-peer-raw-02.log` (SHA-256 `2595a32de7483332c5bc19ac204a0d64d06d7cbef9b5958a700fb9b253455ae7`). Clippy accepted all targets with warnings denied in `history-v3-clippy-01.log`. These checks do not qualify an installed release.

## Measured SDK file custody

[Run 50906454302](https://github.com/hculap/Proven/actions/runs/50906454302/job/157139798855) used controller `af9adb1ac401f121d4799621652cb22dae85464f` and unsigned SDK [50901441995](https://github.com/hculap/Proven/actions/runs/50901441995) at `36de0465457423175307d7b6aa598dfa0162bcdd`. Its CLI SHA-256 was `e3a212135c4229aaf60d70cd2c4e2f06ca3cae74dcf79a30c5d1c3cac3a69ada`. The [archive](https://github.com/hculap/Proven/actions/runs/50906454302/artifacts/17484506034) has ZIP SHA-256 `3c284a12e5d7c96b35986d926bb1dcfc2c78891a01b396112f3b67f631d6d6a3` and guest inventory SHA-256 `c8ca976936210dbc286304c672c8b9cec9a951d198075d715cc47448aea8b201`. Two offline projections using [installed.py](installed.py) agreed at `1d4c7c4f7f2ea1ae0461e425ab8327d387e5121acd6be4b8168e9463007f5530`.

| Hello view | External seconds | Graph seconds | Program seconds | CLI seconds outside the peer calls | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| First | 126.657217 | 27.335314 | 39.159927 | 56.089613 | PROVED |
| Edited | 17.091212 | 0.849315 | 12.639012 | 3.602681 | PROVED |
| Broken | 9.188095 | 0.806403 | 5.785398 | 2.596132 | REJECTED |
| Repaired | 16.959384 | 0.644546 | 11.888685 | 4.425998 | PROVED |

Source for the table is the run's `measurements` in [installed.json](installed.json), rounded from nanoseconds. The first call also spent 4.072148 s in the separate upstream command. The reader reconciles all 11, 5, 3 and 5 program actions in order. Repair restored the initial output identity on a fresh publication. The rejection had no published executable. Both successful warm calls exceeded 10 s. This exercise used only the Hello project and predates the new history reader. It provides no release credit.

## History reader on an installed SDK

[Run 50910822209](https://github.com/hculap/Proven/actions/runs/50910822209/job/157154759123) used controller `76be25c1483808ea8149130d34ad1eec824e5551` and the unsigned SDK assembled in [50907033029](https://github.com/hculap/Proven/actions/runs/50907033029) from `769f88f940f47ae81dce288aae2d73da86b61bbe`. The client ran `prove --strict --json` on the same live operator across the four views. Each edit has a new graph, executed actions, command log, history check and run ID. The cold view also ran the upstream restoration.

| Captured Hello call | External seconds | Query | Build | Other | Decision |
|---|---:|---:|---:|---:|---|
| Initial | 106.956672 | 26.774350 | 38.939603 | 36.889278 | PROVED |
| Edited | 17.403754 | 1.204831 | 13.115303 | 3.083385 | PROVED |
| Incomplete proof | 9.328164 | 0.929651 | 6.158266 | 2.240006 | REJECTED |
| Repaired | 17.969055 | 1.010188 | 13.432822 | 3.525812 | PROVED |

All times come from `50910822209.measurements` in [installed.json](installed.json), rounded from nanoseconds. Two offline reads via [installed.py](installed.py) matched SHA-256 `f6e6f84a75988970c609f46eabfdb011c9b3cc324784954a6b2b58f61c13f84b` for the three archived runs. The edited call alone took over ten seconds. These unsigned Hello observations lack the signed domain exercise and service restart required by LAT01–04. The runners differ between runs, so the times cannot isolate the effect of this change.

See [the separate driver study](DRIVER.md) for proof artifact comparisons and failed starts.
