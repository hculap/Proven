# Independent technical review of the signed R8 SDK

**The SDK distribution checks passed. The original signed workflow remains failed.** As technical reviewer `toolchain-review`, I checked [sdk-v0.1.7-r8](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.7-r8) at [7dde37421827058d57ae24aa291c838d573a4dab](https://github.com/hculap/Proven/commit/7dde37421827058d57ae24aa291c838d573a4dab). The operator reviewed the evidence separately.

[Inventory run 50777033832](https://github.com/hculap/Proven/actions/runs/50777033832) authenticated twelve input archives covering eight distinct worker boots. [Qualification run 50778633733](https://github.com/hculap/Proven/actions/runs/50778633733) used the same inventory and returned [`CANDIDATE_CROSS_CHECKED`](qualification.json). I matched the [replay archive](https://github.com/hculap/Proven/actions/runs/50778633733/artifacts/17428720917), SHA-256 `5a42872cdd3565130a94802f0f718678a9d9c3ba4d711e2976c2eaa0efc16a65`, to the original records and review decisions.

## SI04 passed · Authenticity, installation and update

I verified the manifest signature against independently supplied trust material and checked the [descriptor](descriptor.json), source, bootstrap, compiler, Rust CLI, dependency locks, notices and SBOM. Both Linux x86-64-v3 builds produced archive SHA-256 `dd8d63c514f8c333f567d85dc7af027b57b0a3f4c17d5db2caef12848bb6f601`. Both builds refused an altered compiler. The hosted replay verified both anonymous downloads and the previous release signature. The [R7 to R8 upgrade](https://github.com/hculap/Proven/actions/runs/50764891098/job/156668322891) succeeded. All nine negative cases returned 3 and preserved the working installation.

### Why the original jobs failed

In [signed run 50764891098](https://github.com/hculap/Proven/actions/runs/50764891098), the [first](https://github.com/hculap/Proven/actions/runs/50764891098/job/156668322819) and [second](https://github.com/hculap/Proven/actions/runs/50764891098/job/156668322966) exercises each returned 0. On both workers the observer and process index returned 6 pending classification. The workflow step returned 1. Each trace covered 5,044 executions with no lost records. I reviewed all 1,329 pending events per installation.

In each index, `check/432` lacked a compiler input for the test-only diagnostic. I matched the reconstructed launcher, process ancestry, path, device and inode to the earlier compiler actions on that worker. This supports a native diagnostic purpose. It supplies no fresh measurement of the transient compiler bytes or production proof. The unchanged observer returned 0 with each separate review. I found no Python delegation of CLI implementation in these traces. The original statuses remain in the replay alongside `replay/first/reviews` and `replay/second/reviews`.

## Command and application evidence

Each installation exercised 45 command invocations, including all nine commands, help, JSON, collisions and stale artifacts. The two `installed/evidence/actions.json` ledgers together show **twelve successful full verdict and publication pairs** and two broken proofs rejected before publication. Separately, each installation recorded six auxiliary publications for the unchanged mutation control, test preparation and four harnesses. The diagnostic timing job has its own restored proof.

All [nine comparison fields](differences.json) matched. The [first standalone job](https://github.com/hculap/Proven/actions/runs/50764891098/job/156686563984) and [second standalone job](https://github.com/hculap/Proven/actions/runs/50764891098/job/156689874633) ran the starter without the SDK. Both matched the verified verdict and publication, SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. I checked the observed request and response bytes for `/hello` and `/openapi.json` across all six original, edited and standalone launches. HTTP behavior remains tested.

## SI05 passed · Measured developer workflow

These are individual observations in seconds, rounded from [timings.json](timings.json) and the [second installation’s session](https://github.com/hculap/Proven/actions/runs/50764891098/artifacts/17425289581). Compiler bootstrap ran separately. The first proof is included in creation through first response.

| Milestone | First installation | Second installation |
| --- | ---: | ---: |
| Public download | 39.592 | 62.616 |
| Verified installation | 60.391 | 64.235 |
| Project creation through first correct response | 144.188 | 164.372 |
| First full proof through executable publication | 131.676 | 149.073 |
| Build command | 142.728 | 158.102 |
| Repeated build command | 150.700 | 166.961 |

The [diagnostic job](https://github.com/hculap/Proven/actions/runs/50764891098/job/156668322883) measured 143.796 s from edit to actionable diagnostic. CLI and MCP checks of the same broken proof took 143.783 s and 149.347 s. Repair through recheck took 138.143 s. The restored full proof command took 190.749 s. Both a protected dependency change and an altered cache record were refused. I checked the raw clocks, job waits, cache origin, memory measurements and failure statuses. These timings set no performance target.

This review covers SDK01–SDK06 and SI04–SI05 for this distribution only. Native FULL still requires G1–G6 including protected CI, T13 and T14. The public demo also requires separate G7 generality and trial evidence, G8 agent evidence and the remaining G9 checks under SI01–SI03. This review grants no owner approval or application permissions.
