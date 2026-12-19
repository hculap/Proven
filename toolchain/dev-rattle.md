# Local diagnostics on the ARM development host

The launcher is for reviewed, single-crate source during development.
It cannot produce a verdict or an application. Keep its caches and logs
out of acceptance runs. Native x86-64-v3 builds remain necessary.

## Preparation

Use the unmodified upstream checkout at `out/upstream` and the verified
`out/input/<run>/handoff/handoff.tar` identified by
[`compiler.lock.json`](compiler.lock.json). Use Python 3.11 or newer.
The host requires Bubblewrap, qemu-x86_64, taskset and prlimit.

```bash
python3 -IB tests/evidence/test_dev_rattle.py
python3 -IB toolchain/dev-rattle.py prepare
```

The tests exercise the parser with inert fixtures. Preparation checks
the compiler digest and the upstream library inputs, then runs only
QEMU's version query. The sandbox gets a private network namespace,
a clean environment, at most two CPUs and a 2,800 MiB address space
limit. Its mutable outputs stay in a private directory under
`out/input/dev-rattle` or in its temporary filesystem.

## Source and body diagnostics

After M0a passes, use the following commands from the repository root.
The MIR step reports frontend errors, including errors inside function
bodies. It does not check the logical claims. On first use without a
bundle it generates the required library interfaces from pinned source.
For a crate using only core, add `--core-only` to skip std.

```bash
python3 -IB toolchain/dev-rattle.py warm
python3 -IB toolchain/dev-rattle.py mir toolchain/m0/numeric --name proof_probe
python3 -IB toolchain/dev-rattle.py mir toolchain/m0/tcp --name tcp_probe
```

## Local theorem trial

The trial requires a reviewed bundle built with this compiler. In the
verified external Bazel module after the successful `//:program` build,
the controller can create it with the following command.

```bash
bash "$repo/toolchain/dev-rattle-pack.sh" "$work/evidence/program.dev.tar.gz"
```

After independent verification of the archive and its provenance, set
`BUNDLE` to its local path and `SHA256` to the verified digest. From
the repository root run the commands below.

```bash
python3 -IB toolchain/dev-rattle.py bundle "$BUNDLE" --sha256 "$SHA256"
python3 -IB toolchain/dev-rattle.py trial toolchain/m0/numeric --name proof_probe --only larger
python3 -IB toolchain/dev-rattle.py trial toolchain/m0/numeric --name proof_probe
```

The launcher reads the dependency arguments from `program.dev` as data
and invokes `rattle theorem --trial` directly. It includes `specs/`,
`lemmas/` and `proofs/` according to the pinned rules. Supply the actual
Bazel crate name and a directory containing `src/main.rt` or `src/lib.rt`.
The supported trial shape is the default core and std dependencies.
Use `--tests` to include test definitions. The launcher does not run them.
Report a resource or emulation failure separately from an open goal.
