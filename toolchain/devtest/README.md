# Rattle developer trial calibration

This host-only experiment uses the existing reviewed linked
[probe crate](../cycle/link/app) and its [runtime](../cycle/link/runtime).
It calls the Rust test binary on a sealed copy in the x86-64-v3 guest.
It does not launch the application. This is diagnostic calibration
and cannot establish a full program verdict or replace CLI acceptance.

Use the same detached, authenticated inputs as the controller's M3 job.
Obtain the pinned compiler and library with the existing controller.
From a previously empty `out/build` created with its `evidence/` folder
and `evidence/proven.sha256`, run the preparation and guest steps below.
Only the first two commands use the network for tool preparation.
The controller already runs in a disposable, approved hosted VM.

```bash
env -i PATH=/usr/bin:/bin:/usr/sbin "$GITHUB_WORKSPACE/toolchain/cycle/prepare.sh"
env -i PATH=/usr/bin:/bin "$GITHUB_WORKSPACE/toolchain/cycle/rust.sh" fetch
mkdir -m 700 devtest
cp -R upstream-cache devtest/upstream-cache

"$GITHUB_WORKSPACE/toolchain/guest.sh" "$GITHUB_WORKSPACE/toolchain/cycle/work.sh" warm
"$GITHUB_WORKSPACE/toolchain/guest.sh" "$GITHUB_WORKSPACE/toolchain/cycle/rust.sh" inspect
"$GITHUB_WORKSPACE/toolchain/guest.sh" "$GITHUB_WORKSPACE/toolchain/devtest/probe.sh"
```

The Python adapter is operator tooling. Each invocation gets its own
input copy, absent home, absent evidence path and a checked copy of
the pristine upstream cache. Temporary workspaces are removed after
capture. Always preserve and externally seal the entire `evidence/`
tree, including failed attempts. Inspect `evidence/devtest/observations.json`,
each case's `input/`, `inputs.json`, `request.json`, `engine.log`, and
the driver's detailed `link/` records documented in the
[engine API](../../tools/proven/src/engine/README.md).

The expected cases in [probe.py](probe.py) cover successful and filtered
trials, an unmatched prefix, invalid source syntax, an open obligation,
an invalid proof field, a wrong term, an unrecognized frontend error
and a list of 101 function failures. The pinned compiler limits its
printed errors to 100. The last case requires the actual missing
diagnostic from a separate filtered attempt. Keep the raw status and
comparison failure if a particular compiler diagnostic differs. Resolve
differences by reviewing the pinned tool and original inputs.
