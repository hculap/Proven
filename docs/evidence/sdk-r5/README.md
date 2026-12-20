# Signed SDK candidate R5

The [release](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.4-r5) came from [`e3e2d4ef1c64905306d41a75a3599aa48f7998e1`](https://github.com/hculap/Proven/commit/e3e2d4ef1c64905306d41a75a3599aa48f7998e1). The [original run](https://github.com/hculap/Proven/actions/runs/50610002878) retained failures on both installation jobs. The process classifier left a diagnostic launcher unresolved. A separate reviewer checked the native execution purpose against the compiler actions and same-worker launch records. The [inventory check](https://github.com/hculap/Proven/actions/runs/50616310565) and [independent qualification](https://github.com/hculap/Proven/actions/runs/50617034595) preserve both original captures, the review and the new classification. [Qualification](qualification.json) covers the candidate distribution.

## Evidence

Use the [signed installation procedure](../../../release/README.md) with the matching independently delivered policy, public trust roots and verification scripts. The first and second public downloads and the original evidence archives belong to the [qualification run](https://github.com/hculap/Proven/actions/runs/50617034595). Its [replay archive](https://github.com/hculap/Proven/actions/runs/50617034595/artifacts/17362074504) has digest `sha256:1e0d16bbb5f58e27a9e06fcc7aede5210a641dc400b3438a4b17384671aa9685`. The [comparison](differences.json) records the identities compared across installations. [First installation and diagnostic measurements](timings.json) include queue intervals, cold and warm commands, host, cache, failure and memory records. The second installation has separate raw records in the original run. The [operator procedure](../../../release/QUALIFICATION.md) describes the checks.

| Measured subject | SHA-256 |
| --- | --- |
| Distribution archive | `8ffb7727341973b280f677342b42ef8e9174ae7e40126c5d98b1329792c18949` |
| Command binary | `94c3cfe6a291cac39f4553666242d31a5b0e654b448fbc6a740b733dd4ad57ee` |
| Compiler | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| SDK lock | `1070a0a48be89157ac8becdd1ba1ced89d4da7972d5d58cc67b7d92bab68e64d` |
| Original Hello ELF, `p-cfcb7c5d7fe4250f4b4ad5a49e81ba24` | `14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e` |
| Repaired Hello ELF, `p-f0308294fd3133026148a9ba3cb696b5` | `7faf329e005130d910dc0a21f6b13db30a26ca2bb2aa31762795d11eebed0588` |

## Measured intervals

The installation and diagnostic jobs use separate clean environments. The table shows single observations in seconds, rounded from [the raw clocks](timings.json). The first proof is included in project creation through the first correct response. Compiler bootstrap is recorded separately.

| Observation | Seconds |
| --- | ---: |
| Public download on the installation host | 60.536 |
| Installation and verification | 44.421 |
| Creation through first correct response | 166.864 |
| First proof through publication | 149.799 |
| Build command | 161.479 |
| Repeated build command | 158.023 |
| Edit through actionable diagnostic | 106.915 |
| CLI on that diagnostic input | 106.903 |
| MCP on that diagnostic input | 114.026 |
| Repair through check | 108.070 |
| Restored proof command | 132.564 |

## Known failure

The [later decision controls](https://github.com/hculap/Proven/actions/runs/50610477243) at [f6262ee](https://github.com/hculap/Proven/commit/f6262ee84d20b29a827620f1e7509aca6cc1e0a3) exercised the same R5 product sources with a separate controller. When the test targeted loss of the sixth authorization reply before `M-DEADLINE`, the CLI and both MCP versions returned `REJECTED` with response exit 3, `INDIRECT_PATH` and `MUTATION_ERROR`. Exit 6 with `CHECKER_REJECTED` was required. The observer stopped at this discrepancy before writing the last `lost.json`. These failures are independent of the passing [installed controls](https://github.com/hculap/Proven/actions/runs/50612504448). [The R6 correction](https://github.com/hculap/Proven/commit/9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a) requires its own observations.
