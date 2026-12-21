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
