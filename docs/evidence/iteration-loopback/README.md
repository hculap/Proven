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
