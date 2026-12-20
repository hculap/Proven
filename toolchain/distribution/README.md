# Building a native SDK

The release controller owns the trusted source, project and checker approvals, job isolation, run identity and publication decision. The scripts here prepare the package and replay its contents in a private guest. They never sign, upload, update an installed version, or issue a release decision. Production release operators also use the [signature, download, installation and update procedure](../../release/README.md).

## Operator inputs

Use a fresh disposable GitHub-hosted Linux x86-64-v3 runner, a read-only reviewed checkout and an empty `out/build`. Follow the authenticated compiler and library import procedure used by [the cycle workflow](../../.github/workflows/history.yml) and the [approved checker import](../cycle/fetch_checker.py). The source run and commit must be verified outside the writable application. Prepare the five lines of `evidence/runner.txt` from the exact source SHA, run number (`GITHUB_RUN_ID`), attempt, image OS and image version. Write `gh-RUN-ATTEMPT` to `evidence/run-id`, the actual `GITHUB_REF` to `evidence/ref` and the tracked file digest list to `evidence/proven.sha256`. Preflight accepts branches and tags. A release requires `refs/tags/sdk-vVERSION-rSEQUENCE` at the agreed commit and a positive sequence chosen by the trusted operator.

Required initial files include `out/incoming/rattle`, `out/stdlib/{library.tar.zst,ready/library-cache}` and `out/build/checker/{binding.json,program}`. Retain the original upstream library archive after extraction. The connected steps fetch only locked dependencies and original notices. In `out/build`, run

```bash
set -euo pipefail
tc="$GITHUB_WORKSPACE/toolchain"
env -i PATH=/usr/bin:/bin:/usr/sbin "$tc/cycle/prepare.sh"
env -i PATH=/usr/bin:/bin "$tc/cycle/rust.sh" fetch
env -i PATH=/usr/bin:/bin:/usr/sbin "$tc/distribution/fetch.sh"
"$tc/guest.sh" "$tc/cycle/work.sh" warm
```

The last step records the isolated image and upstream proof replay. Keep the unmodified action log and its receipt under `evidence/upstream`. The builder replays the log against the protected lock. It extracts a separate copy of the cold archive, validates every file, and includes only that copy as `lib/upstream-cache`. No local application proof, warmed Bazel cache or arbitrary repository directory is included.

Before assembly, prepare `distribution/share` in the same private operator area. This must contain the reviewed `projects.json` with the exact source revision, image identity, starter `examples/hello` and project policy paths. Include the approved baseline files, tests, mutations, claims, references and other reviewed SDK material they use. Use direct files without shared inodes or symlinks. Keep Inventory, trials, credentials, scratch state and previous builds out. The controller authenticates this selection against protected sources. The resulting exact map is retained in `payload.json`. The builder checks registry completeness, adds the runtime, shared proofs, checker, licenses, trust limits and dependency locks, and checks that `share/templates/hello` and the reviewed starter are identical. Trial agents must never obtain a controller credential or write to an approved policy.

## Offline builds

For a rehearsal, still in `out/build`, run

```bash
"$tc/guest.sh" "$tc/distribution/build.sh" preflight
```

This produces `proven-VERSION+build.RUN-x86_64-linux-v3` assets. Their manifest has format `proven.preflight.v1`, no release sequence and no signer workflow. The signed installer rejects this format. A distinct release job at the approved tag instead runs

```bash
"$tc/guest.sh" "$tc/distribution/build.sh" release "$SEQUENCE"
```

The operator supplies the independently approved numeric sequence. Every job needs fresh output paths. The builder uses the pinned offline Rust tools inside the guest, executes `cargo build --release --locked --offline --example measure`, seals the SDK with that tool and compiles `--bin proven` with `PROVEN_SDK_DIGEST` equal to the exact seal digest. It requires fresh Cargo artifact events for both executables. The release manifest authenticates the native CLI externally so the executable can pin the rest of the SDK without a hash cycle.

The SDK includes the accepted bootstrap compiler, upstream source and dependency notices, the complete original notices archive, Zig and LLVM tools, Bazel and pinned repository inputs, the checked acceptance program and binding, the cold library cache, policy baselines and template. See `share/notices/ASSUMPTIONS.md` for the six PRD trust assumptions and limitations. All paths, modes, links and file hashes are sealed. The native CLI and measurement tool must reject substitution of an alternate x86-64 ELF at the compiler path. The original is restored and remeasured before packaging.

## Outputs and interpretation

* `distribution/assets` holds the GNU archive compressed with zstd, a CycloneDX 1.6 SBOM and a canonical manifest. The tagged version remains unsigned until the separately authorized signer verifies the provenance and exact outputs. Preserve the authenticated package independently of the evidence archive.
* `distribution/sdk` is the assembly tree. `distribution/replay/sdk` is a fresh extraction. The builder checks the raw archive digest, layout, inventory, file bytes and ABI with the installation routines before calling `proven new sample --json` in a fresh directory. It compares all starter files and remeasures the SDK. No prefix is activated. SDK05 and SI05 separately require independent user-side rehearsal, measurements and raw logs.
* `evidence/distribution/result.json` records the run, source, image, steps, monotonic build duration, artifact identities and state. An `ASSEMBLED` state records successful assembly and local replay only. `signed` is always false here. Also retain `evidence/{distribution,rust,sdk,upstream}`, input manifests, bootstrap, checker and guest-image evidence, dependency notices and the complete job checksum list. Failed jobs retain the failing command, exit, diagnostics and any emitted `failure.log`.
* Each measured process gets its invocation, raw output, exit code, timestamps, elapsed time, GNU time statistics and sampled session RSS. Session RSS can count shared pages multiple times. Record workflow queue time separately. These measurements cover the builder and its controls. Public user timings have different inputs and must be captured separately.

## Offline controls

```bash
python3 -IB toolchain/distribution/test_distribution.py -v
python3 -IB release/test_release.py -v
```

To also check the actual upstream action log and previously authenticated checker, set `PROVEN_BUILD_EVIDENCE` to the isolated run's absolute evidence path containing `upstream/spawns.json`, and `PROVEN_CHECKER_EVIDENCE` to the authenticated absolute directory containing `program` and `binding.json`. Supply these to the first command. These data checks cannot replace a fresh hosted build.
