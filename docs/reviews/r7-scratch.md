# Interrupted build cleanup

[Standalone worker 156220964630](https://github.com/hculap/Proven/actions/runs/50628242810/job/156220964630) at `e622f4cd2a2f13959a33a4510a006a1796a455c6` failed while leaving the reviewed JSON timeout case. The observer reached final collection after its in-flight metric check and strict-report capture. The final snapshot encountered a remaining private `module/bazel-testlogs` link. A second rejection while archiving the crash lost the command streams. This run cannot establish T11 or T12. The CLI archive SHA-256 is `78efb6ff537c1918768aefdc57866df222e4e2edf56e2096f24a50eed1e3f771`. Its index covers 2,338 files and hashes to `03d55fc9c36904f438761743a8085fbec9fea58f9284766889a237b1d45f8b83`.

An independent host test raced removal of 256 empty action directories against the original disposable-tree destructor. One vanished directory could interrupt traversal before deletion. The test left 29 of 32 private roots behind with the original code (log SHA-256 `121e1c7f16c2cb45cb22b6ce3a8eef3962f8b13e167fe03c4f3073f2fe0d11c2`). Substituting the corrected destructor in the same fixture left zero of 32 (log SHA-256 `da6ba948e35f50450b711574995be1ba50c0e6895564ed21a9fa79a428d32dad`). Each run preserved the external sentinel. Scheduling affects these counts. This reproduces a resource leak compatible with the observed failure. The lost stderr prevents a more specific causal attribution.

[The cleanup change](../../tools/proven/src/host/build.rs) at `ec1fdd0` and `7f090af` opens and verifies each directory before changing its permissions. It walks by file descriptor, tolerates disappearing children, uses bounded retries for missing entries and nonempty directories and requires disposal before returning success. A persistent cleanup failure disqualifies the intentional mutation timeout by adding a host error alongside the original diagnostic. This relies on a private worker directory, exclusive of hostile writers. [The observer change](../../toolchain/cli/acceptance/run.py) at `a0003a2` preserves direct timeout logs first, then refuses an unsafe archive. No rejected workspace can receive a success receipt. The [in-flight calibration](timeout-calibration.md) and expected decisions remain unchanged.

Run the regressions from the project root using the locked Rust environment and Python host utilities.

```sh
(cd tools/proven && cargo test --locked --offline --bin proven interrupted_build_discards_private_tree_even_as_actions_disappear)
python3 -IBS toolchain/cli/acceptance/test_incident.py
```

The Rust test uses a read-only module with a directory symlink and verifies that the target stays unchanged. It covers success and early exit. The observer tests exercise seven conditions including the unexpected link, a shared stream and a nonzero collection exit. Both hosted CLI and protected qualification must still be inspected for the release source.
