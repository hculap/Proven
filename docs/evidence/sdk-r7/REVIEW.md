# Independent technical review of the signed R7 SDK

**Distribution checks passed.** I reviewed [`sdk-v0.1.6-r7`](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.6-r7) from [`7401ad6ebaa7fc51324fbec66a004ba59309ebcb`](https://github.com/hculap/Proven/commit/7401ad6ebaa7fc51324fbec66a004ba59309ebcb). I served as the technical reviewer `toolchain-review`. The operator separately made the distribution decision.

## Which result to use

[Signed run 50648173839](https://github.com/hculap/Proven/actions/runs/50648173839) produced the candidate. [Inventory run 50655200357](https://github.com/hculap/Proven/actions/runs/50655200357) authenticated twelve input archives and eight distinct runner boot identities. I checked the inventory digest `6713081f4f486733e070c8f328ed0c891ba85233c4f30f5b545dbb887bc95433` against the original captures.

[First qualification 50655760836](https://github.com/hculap/Proven/actions/runs/50655760836) succeeded but is superseded. Its operator review counted all fourteen build invocations as publications. I checked the action records under `replay/{first,second}/installed/evidence/actions.json`. Each installation produced six successful full verification and publication pairs. The broken proof in each failed at theorem checking before any verdict or publication. **Twelve builds published executables and two correctly rejected the broken proof.** The twelve publications comprise eight starter builds and four edited or repaired builds.

Use [corrected qualification 50655972580](https://github.com/hculap/Proven/actions/runs/50655972580) and its [replay archive](https://github.com/hculap/Proven/actions/runs/50655972580/artifacts/17377694275), SHA-256 `d49476ba56f8971905fd125de89c9fef479ee2e206a05d49972c06405fd91852`. The operator corrected the review text and its digest. I checked that both technical reviews, their supporting records, all measurements and the inventory were unchanged. Only `reviewSha256` changed in the qualification result. The corrected `replay/qualification.json` is `CANDIDATE_CROSS_CHECKED`, SHA-256 `223bd26ae76253fae16656d0398d1c1e2e132220f9007b6971b950f8c4753336`.

## SI04 passed · Package integrity and delivery

I verified the published signature against the independent trust policy and public roots. I matched the source, compiler, Rust CLI, dependency locks, platform, licenses, notices and SBOM with both build receipts. The hosted replay verified both anonymous public downloads and the previous release signature. Both Linux x86-64-v3 builds produced archive SHA-256 `f22cd2feb90c1305409d8c4e60de558d1705a5453dcbd577f93ad2ec26d30bd9`. Both refused an altered compiler. The [R6 to R7 upgrade](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684788) succeeded. All nine negative cases refused changes with exit 3 and preserved the working installation. These included an invalid signature, an untrusted key, incompatible tooling, corrupted archive bytes and a downgrade. See `replay/inventory.json`, `replay/verified-release/verified.json` and `replay/comparison/differences.json`.

**Original failures remain visible.** The [first](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684710) and [second](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684760) installation exercises completed successfully. Each observer returned 6 and each Actions step returned 1. I examined the 1,329 events needing a purpose judgment among 5,044 recorded product executions on each host. Neither capture lost kernel events. The unresolved `check/432` compiler invocation came from the test diagnostic launcher prepared by `check/419`. That action did not declare a new compiler input. I matched reconstructed scripts, their measured hashes, the worker, execution root and compiler file identity to the earlier compiler actions on each host. This establishes the diagnostic role for the measured runs. It gives no production proof credit. See both `replay/{first,second}/reviews/` directories and both `audit-result.json` records.

Both installed Rust CLIs exercised all nine commands, help, JSON and error paths. I found no delegation of CLI implementation to Python in those traces. All nine comparison fields matched. The [first standalone run](https://github.com/hculap/Proven/actions/runs/50648173839/job/156300461214) and [second standalone run](https://github.com/hculap/Proven/actions/runs/50648173839/job/156304894080) used the same starter ELF as the checked verdict and publication, SHA-256 `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc`. I checked the observed loopback responses for `/hello` and `/openapi.json`. Their byte behavior remains tested.

## SI05 passed · Measured developer workflow

These are single observations in seconds, rounded from `replay/first/timings.json` in the corrected archive. The first cold proof is included in creation through the first correct response. Compiler bootstrap ran separately.

| First clean installation | Seconds |
| --- | ---: |
| Public download | 46.018 |
| Verified installation | 60.238 |
| Project creation through first correct response | 152.678 |
| First full proof through executable publication | 139.247 |
| Build command | 148.619 |
| Repeated build command | 159.059 |

The separate [diagnostic run](https://github.com/hculap/Proven/actions/runs/50648173839/job/156289684751) measured 115.720 s from edit to actionable diagnostic. CLI and MCP checks of the same broken proof took 115.708 s and 117.992 s respectively. The repair through successful recheck took 113.591 s. The restored full proof command took 132.999 s. The stale protected dependency and altered verdict cache record were both rejected. I checked the raw clocks, queue intervals, host, memory, cache origin, failure statuses and separate build identities. The second clean installation retained its own measurements under `replay/second/installed/evidence/result.json`. Its build and repeated build took 198.620 s and 210.530 s. These measurements impose no speed threshold.

## Release boundary

This review supports SDK01–SDK06 and SI04–SI05 for the signed distribution. The final demo still requires an independent native FULL determination under G1–G6, including protected CI and the T13 extension and T14 clean reproduction. SDK installation does not discharge those trials. The final decision must also account for the G7 generality proofs and independent application trial, G8 agent safety and autonomy, and the remaining G9 checks for intent, non-vacuity and controlled semantic change under SI01–SI03. This review grants no application permissions or owner approval.
