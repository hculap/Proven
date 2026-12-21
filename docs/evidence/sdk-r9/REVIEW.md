# Independent technical review of the signed R9 SDK

**SDK01–SDK06 and SI04–SI05 passed for [sdk-v0.1.8-r9](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.8-r9) at [eb28db19e760a4a5729c2cd87b154959b521aa1c](https://github.com/hculap/Proven/commit/eb28db19e760a4a5729c2cd87b154959b521aa1c).** The [signed workflow](https://github.com/hculap/Proven/actions/runs/50803165632) remains failed. The [separate qualification](qualification.json) returned `CANDIDATE_CROSS_CHECKED`. I reviewed the records offline as `toolchain-review`. The coordinating engineer made the separate operator decision.

## Acquisition and custody

[Inventory run 50815523311](https://github.com/hculap/Proven/actions/runs/50815523311) bound 12 input archives covering eight distinct worker boots. [Qualification job 156829242499](https://github.com/hculap/Proven/actions/runs/50816927275/job/156829242499) used that same inventory. I checked the [replay artifact](https://github.com/hculap/Proven/actions/runs/50816927275/artifacts/17445017218) against the GitHub metadata, both controller assignments and the original observations. While the artifact is available, check it in an empty directory.

```bash
gh api repos/hculap/Proven/actions/artifacts/17445017218/zip > replay-1.zip
echo '3246c31d5f90c30d2f142096d9b82cf8f929d5ff23345fa2f2575352fcc56958  replay-1.zip' | sha256sum --check
```

The archive's `export.json` binds 155 other records, including `replay/inventory.json`, `replay/review.json` and both technical decisions under `replay/{first,second}/reviews/`. See the [replay procedure](../../../release/QUALIFICATION.md).

## SI04 · Package and installation

Both Linux x86-64-v3 builds produced archive SHA-256 `c742c157326322feeba40c7d707621c3ee34ecb0e62e9e06f94b39a3b06f5a6e`. I checked the [descriptor](descriptor.json), bootstrap, native compiler and CLI, dependency locks, component notices, SBOM, two anonymous downloads and the signed manifest against independently supplied trust material. Both builds rejected the substituted compiler. The [upgrade from R8](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409488) succeeded. All nine negative controls returned 3 and preserved the active installation.

### Why the original jobs failed

The [first installation](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409479) and [second installation](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409539) each completed the exercise with exit 0. Both observers and process indexers returned 6 pending review, and both workflow steps exited 1. I examined each trace of 5,044 executions with no lost records and classified all 1,329 pending events per installation.

In each trace `check/432` lacked a matching compiler input in the test diagnostic's spawn log. I reconstructed the launcher from the protected template and action graph and matched the compiler ancestry, path, device and inode to earlier measured actions on the same worker. These observations establish a native diagnostic purpose. They provide no fresh measurement of the transient compiler bytes or production proof. The unchanged observer returned 0 with each review. I found no Python delegation of CLI implementation in these traces.

### Commands and executables

Each clean installation exercised 45 CLI invocations including all nine commands, help, JSON, name collisions, stale substitutions and a broken proof. The two `actions.json` ledgers together show **12 successful full verdict and publication pairs** and two broken proofs rejected before publication. Each installation additionally produced six auxiliary pairs for the unchanged mutation, test preparation and four harnesses. All [nine compared fields](differences.json) agree across installations.

I matched the supervisor and child PIDs to the published images. The [standalone](https://github.com/hculap/Proven/actions/runs/50803165632/job/156819019729) and [repeat](https://github.com/hculap/Proven/actions/runs/50803165632/job/156817607641) workers ran the starter without the SDK, SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. Across both installations, all four installed starts and two standalone launches served the expected `/hello` and `/openapi.json` bytes. HTTP remains tested.

## SI05 · Observed developer timings

Seconds below are rounded from [timings.json](timings.json) and the [second installation](https://github.com/hculap/Proven/actions/runs/50803165632/artifacts/17441914390). Each worker started with empty user caches. The first verification is included in creation through first response. Compiler bootstrap ran separately.

| Milestone | First installation | Second installation |
| --- | ---: | ---: |
| Public download | 42.990 | 49.002 |
| Verified installation | 65.675 | 65.803 |
| Creation through first correct response | 184.039 | 168.410 |
| First full proof through executable publication | 167.903 | 152.796 |
| Build command | 170.027 | 168.803 |
| Repeated build command | 190.419 | 172.742 |

The [diagnostic job](https://github.com/hculap/Proven/actions/runs/50803165632/job/156794409498) measured a 107.599 s cold check. Warm edit through diagnostic took 1.845 s, the CLI check 1.828 s, the same broken proof over MCP 1.536 s and repair through recheck 1.831 s. The edit and repair each invalidated the proof module and its dependent theorem module. A separate restored full proof command took 114.587 s. Protected dependency and cache changes were refused. I verified the clocks, inputs, cache lineage, memory, queue measurements and failure statuses.

All four warm windows met the provisional five-second screen. The [developer workflow](../../POC-DEVELOPER-SCOPE.md) still requires its own signed evidence and independent review, including an edit during a running watch session. This distribution review does not certify G1–G6, T13, T14, G7 generality and trials, G8 agent evidence or the remaining G9 requirements SI01–SI03. It grants no application permissions or final release approval.
