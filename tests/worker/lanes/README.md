# Worker process controls

Use a disposable Linux account with only its primary group, user namespaces,
Bubblewrap, the pinned nightly and the offline Cargo registry. Work directories
must be fresh. The runner mounts only the required tools and sources, creates
private SDK, work and PID namespaces and builds a protocol fixture there. It
copies the exact production lane sources, adds a test-only owner adapter in
the disposable tree and never launches a captured image.

```bash
bash tests/worker/lanes/verify.sh "$TOOLCHAIN" "$REGISTRY" "$TMP/rust-debug" debug
bash tests/worker/lanes/verify.sh "$TOOLCHAIN" "$REGISTRY" "$TMP/rust-release" release
```

`TOOLCHAIN` contains `bin/rustc` and `bin/cargo`. `REGISTRY` contains the
offline Cargo `cache` and `index` matching `tools/proven/Cargo.lock`.
The adapter accepts the lab process as the parent after verifying the
normal enrollment explicitly refuses it. A genuine resident peer requires
its sibling relationship to the operator in a separate network namespace.

Keep the `REFUSE` and `PASS` lines. Each `witness` row compares a live
process to its idle record, then changes one field at a time. The checks
include PID and thread identity, executable pin, start time, argv, pipes,
working directory, pidfd and owner descriptors. The result only tests the
protocol and process checks. It cannot provide compiler or release evidence.
