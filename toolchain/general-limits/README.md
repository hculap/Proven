# R4 declaration limits

This offline check addresses the list and nesting boundaries in the
[general profile](../../tests/general/README.md). The R4
[inspector](../../tools/proven/src/bin/proven-inspect.rs) calls the
production Rust declaration parser. No application, Bazel action, Rattle
compiler or model runs. This check covers declaration acceptance and
diagnostics only. Keep the separate executable Echo tests and full
verification in the release evidence.

## Reproduce

Use the reviewed ARM development harness `out/input/rust/dev` with
Rust nightly-2026-08-15 and the offline dependencies from the pinned
Cargo.lock. Its networkless bubblewrap namespace mounts the repository
read-only at `/repo`, Rust and Cargo at `/rustup` and `/cargo`, a fresh
tmpfs at `/tmp` and the private report root at `/reports`. Run from the
repository root. Each output directory must be new.

```bash
set -euo pipefail
name="g7-limits-r4-$(date -u +%Y%m%d-%H%M%S)"
out/input/rust/dev /usr/bin/python3 -IBS \
  /repo/toolchain/general-limits/run.py "/reports/$name"
```

Retain the printed SHA-256 independently. To check a captured result
and run the denial tests, set `pin` to that SHA-256.

```bash
out/input/rust/dev /usr/bin/python3 -IBS \
  /repo/toolchain/general-limits/test_capture.py "/reports/$name" "$pin"
```

For another offline host, provide the same mounts and a local Git object
database containing `b74b54673819aca898c15fd008427fe68ecacf2f`.
The driver reads the exact source archive allowlist in `run.py`, builds
`proven-inspect` with a fresh target and `--offline --locked`, and runs
the unchanged [fixture emitter](../../tests/general/boundaries.py) from
that revision. Only the exact UTF-8 `api.toml` goes into each fixture.
The inspector separately reads the pinned Echo catalogue. The optional
witness and expectation stay in the controller record.

## Read the evidence

Find `result.json` in `out/input/rust/reports/$name`. It links the exact
source manifest, build commands, compiler version, inspector digest,
original cases, raw output, error stream and process exits. The checker
preserves repeated diagnostics. The R4 parser checks both model and body
depth and can report the same source span twice. Each observed rejection
must identify the correct key and message with an exact one-based source
span. Generic failures receive no credit.

| Declaration | Expected process exit | Required result |
| --- | ---: | --- |
| Maximum list length 64 | 0 | No diagnostics |
| Maximum list length 65 | 2 | `DECL_BOUND` at `model.Detail.marks.max` |
| Eight nested objects including the root | 0 | No diagnostics |
| Nine nested objects including the root | 2 | `DECL_DEPTH` at `model.Probe.stack` |
