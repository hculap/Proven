# The voting API as a plain Bazel crate

This is the [voting example](../../examples/voting-r7) after generation: the crate that Proven compiles and proves, with an ordinary `BUILD.bazel`. You can build it with Bazel and a Rattle compiler. You don't need the Proven SDK.

Every generated file here is byte for byte the one that was proved on two clean installs after the [recorded run](../../docs/evidence/voting-r7/README.md) of this example, with Rattle commit `3237c14`.

It exists so that other Rattle projects can build a real Proven API with their own compiler and see at once when a release breaks one of its proofs.

```sh
bazel build //interop/voting:voting
```

`MODULE.bazel` expects a Rattle checkout at `upstream/rattle`. To use another one, pass `--override_module=rattle=/path/to/rattle`.

| File | What it holds |
| --- | --- |
| `src/main.rt` | The state, the four handlers with their contracts, the typed dispatcher, and the HTTP shell |
| `src/witnesses.rt` | Tests of the typed dispatcher |
| `specs/Lib.antt` | The rules, from `examples/voting-r7/specs`, and the proofs and statements generated around them |
| `specs/G7Declaration.antt` | The types and the dispatch plan generated from `api.toml` |
| `specs/Generality.antt` | The part of the specification that is the same for every Proven API |
| `proofs/` | The proofs |

**Proved:** each handler meets its contract for every valid state and request, and the dispatcher selects the right one. For a vote that means it is recorded exactly when the poll exists and the option has fewer than 100 votes.

**Tested, not proved:** HTTP and JSON handling, both in [`runtime`](../../runtime) (apart from its size limit for a request) and in the decoding, encoding and HTTP shell of `src/main.rt`.

## Don't edit these files

They are generated. Change the example instead, and write the crate again into an empty folder:

```sh
mkdir out
cargo run --locked --manifest-path tools/proven/Cargo.toml --bin proven-inspect -- \
  examples/voting-r7 examples/voting-r7 out --profile x --phase generate
```

Then copy `out/app` over this folder. The generator needs the Rust version in `toolchain/pins.env`. It runs on any Linux machine and starts no Rattle compiler.
