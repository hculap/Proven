# Verified installation of Proven 0.1.3, candidate R4

The [signed Linux x86-64-v3 candidate](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.3-r4) passed the independent distribution checks. Use this version for isolated qualification on a disposable compatible machine. See the [acceptance ledger](../../REQUIREMENTS-MATRIX.md) for product gates.

## Trusted installation

The release operator delivered `proven-trust-r4.tar` to the owner through the authenticated project conversation on 20 December 2026. The operator recorded the receipt in `out/input/candidates/r4/trust-delivery.log`. A separate verifier checked the bundle against the live [tag source](https://github.com/hculap/Proven/tree/b74b54673819aca898c15fd008427fe68ecacf2f) and the public [authorization anchor](https://github.com/hculap/Proven/actions/runs/50595370600/artifacts/17353885636). It contains the public Sigstore roots, policy, download and install scripts, setup guide and checksums. The SHA-256 delivered independently of the release is `5666ee006df52b5087fc8943d1e52b933bd7ac23c95e0c55f6c33ca691591df8`.

Use the version and digest from your authenticated notice. Obtain that notice separately from the release assets. In an empty private directory with the trusted tar, set `NOTICE_SHA256` to its independently delivered digest.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' "$NOTICE_SHA256" proven-trust-r4.tar | sha256sum --strict -c -
tar -xf proven-trust-r4.tar
TRUST="$PWD/proven-trust-r4"
(cd "$TRUST" && sha256sum --strict -c SHA256SUMS)
```

Read the prerequisites and follow the [installation commands](../../../release/README.md#install-from-a-trusted-release-notice) from the matching bundle. The [R4 quickstart](https://github.com/hculap/Proven/blob/b74b54673819aca898c15fd008427fe68ecacf2f/docs/sdk/USER-GUIDE.md#run-hello) covers the request, shutdown, build and standalone launch. The operator must refresh trust material for a later version.

## Evidence and identities

[Original delivery](https://github.com/hculap/Proven/actions/runs/50595370600) used `b74b54673819aca898c15fd008427fe68ecacf2f`. [Inventory](https://github.com/hculap/Proven/actions/runs/50599705219) and [independent replay](https://github.com/hculap/Proven/actions/runs/50600716542) consumed those original inputs. The operator verified signatures, source, event records and clocks. A second technical reviewer checked the distributions, launch purposes and independent controls. All digests here are SHA-256.

| Subject | Evidence |
| --- | --- |
| [Signed manifest](https://github.com/hculap/Proven/releases/download/sdk-v0.1.3-r4/proven-0.1.3-r4-x86_64-linux-v3.manifest.json) | `d8bd275b76639435844d52976ed5f724e12b140f90d76109470ffa61722df131` |
| [Reassembled SDK](qualification.json) | `939cb019532c7e136be26ac8b110b8cae89e07c6aa2d71f113a81b43f0848b4c` |
| [Native compiler](qualification.json) | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| [Installed Rust CLI](qualification.json) | `c68af59da8835e2ed1359df402b23075bd9dfba0562909dab6209ea9edee6bdf` |
| [Hello ELF on both standalone hosts](differences.json) | `14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e` |
| [Edited application](timings.json) | `7faf329e005130d910dc0a21f6b13db30a26ca2bb2aa31762795d11eebed0588` |
| [Replay archive](https://github.com/hculap/Proven/actions/runs/50600716542/artifacts/17355576868) | `13a529e0d26510de8e7fb956383f637ba29771d63ce71b0f2babbe43ef6c5a4c` |

The [qualification record](qualification.json), [timing samples](timings.json) and [comparison](differences.json) are unmodified exports from the replay archive. GitHub artifacts expire. Retained operator evidence includes `out/input/distribution-tests.HDmZjlqC/gh-replay50600716542/gh-replay50600716542.zip`, the matching `gh-observation-*50595370600` archives and `out/input/candidates/r4/{inventory.ticket,final.ticket,reviews}`. The [replay procedure](../../../release/QUALIFICATION.md) uses `toolchain/release/qualification.py` and independent hosted observers.

## What was observed

The [original exercise](https://github.com/hculap/Proven/actions/runs/50595370600/artifacts/17355346292) and second clean installation each created a standalone project, refused collisions, launched the verified application on loopback, repeated after an edit and exercised every CLI command, including help, JSON and usage errors. The observed SIGINT shutdown status was −2. The broken proof at `initial-returns-clause-examples` exited 4 with no publication. Stale and substituted artifacts were refused. The [R3 to R4 update](https://github.com/hculap/Proven/actions/runs/50595370600/artifacts/17354048171) succeeded, and all nine upgrade rejection cases preserved the active installation. The [comparison](differences.json) lists no unresolved differences.

Both initial installation jobs **failed** with an outstanding purpose review at exit 6. Event `check/432` ran the diagnostic for native tests. Its Bazel invocation wrote local files without another compiler spawn input. The reviewer reconstructed both launchers from protected templates and action data and checked the compiler path, device, inode, prior inputs on the same worker and kernel chronology. Every pending event was individually reviewed. The replay matched 1,329 such decisions per installation and no lost kernel events. See the [review policy](../../../tests/sdk/observer/README.md#purpose-review) and [hosted cross-check](qualification.json). The independent tests and build tooling can use Python. The installed CLI performed its operations natively.

## Measured times

These are single observations from [the two timing records](timings.json), rounded to milliseconds. The cold run started with an empty user cache and used the prebuilt compiler. Queue time was 2 seconds on each host. Driver peaks were 1,429,632 KiB for the exercise and 1,421,320 KiB on the diagnostic host.

| Operation | Seconds | Measurement |
| --- | ---: | --- |
| Anonymous download | 38.679 | Exercise host, transfer events |
| Installation | 58.477 | Exercise host, includes offline verification |
| New project through first HTTP response | 127.703 | Cold starter |
| First proof through ELF publication | 113.857 | Included in the starter interval |
| Build and repeat | 116.980 and 118.348 | Distinct commands with warm inputs |
| Edit through actionable diagnostic | 98.576 | Separate host after the greeting edit, one proof hole |
| CLI and MCP checks | 98.566 and 107.521 | Same diagnostic input |
| Repair through check | 106.145 | Restored proof |
| Strict proof command | 128.845 | Includes 122.714 seconds for proof and publication |

The [diagnostic capture](https://github.com/hculap/Proven/actions/runs/50595370600/artifacts/17354544568) preserves the failed and restored checks, cache inventory, protected-change refusals and proof action evidence. A cache entry cannot establish that a proof ran. No supplemental timing attempt was used for this candidate. The starter proof covers the typed result. HTTP behavior was separately observed.
