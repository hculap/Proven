# Signed SDK candidate R6

The [release](https://github.com/hculap/Proven/releases/tag/sdk-v0.1.5-r6) came from [`64916fd78fb5caae1594e6f947affdd383a748bf`](https://github.com/hculap/Proven/commit/64916fd78fb5caae1594e6f947affdd383a748bf). The [original run](https://github.com/hculap/Proven/actions/runs/50616100686) retained failures on both installation jobs. The process classifier left a diagnostic launcher unresolved. A separate reviewer checked the native execution purpose against the compiler actions and same-worker launch records. The [inventory check](https://github.com/hculap/Proven/actions/runs/50622924212) and [independent qualification](https://github.com/hculap/Proven/actions/runs/50624144259) preserve both original captures, the review and the new classification. [Qualification](qualification.json) covers the candidate distribution.

## Evidence

Use the [signed installation procedure](../../../release/README.md) with the matching independently delivered policy, public trust roots and verification scripts. The first and second public downloads and the original evidence archives belong to the [qualification run](https://github.com/hculap/Proven/actions/runs/50624144259). Its [replay archive](https://github.com/hculap/Proven/actions/runs/50624144259/artifacts/17365641308) has digest `sha256:c4463bb7ce25ea79a90ee764b7a48a5b0100998a02c4efa0f9d097ca9f53ee3a`. The [comparison](differences.json) records the identities compared across installations. [First installation and diagnostic measurements](timings.json) include queue intervals, cold and warm commands, host, cache, failure and memory records. The second installation has separate raw records in the original run. The [operator procedure](../../../release/QUALIFICATION.md) describes the checks.

| Measured subject | SHA-256 |
| --- | --- |
| Distribution archive | `4a47257e4ee7afaf5d74040b4304ae2dd8c3cd36602667943f940ab916e5823d` |
| Command binary | `da8dbb441143f9e4e26e4778d870b640e3296cd9fc2ae0eab7f3a973b158c77b` |
| Compiler | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |
| SDK lock | `a3deb0f5d49b21ad365ae5ef7943814781475f0f89331003822603b9b5c86695` |
| Original Hello ELF, `p-d2cc90f90473513fb69b9b1149ad8519` | `14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e` |
| Repaired Hello ELF, `p-cc6a06ace0276cd1959f6b8c9c9dc5c1` | `7faf329e005130d910dc0a21f6b13db30a26ca2bb2aa31762795d11eebed0588` |

## Trusted installation

Use an isolated Linux x86-64-v3 host with AVX2. Check the [host and tool prerequisites](../../../release/README.md#install-from-a-trusted-release-notice) first. The installation includes the development toolchain.

The operator supplied the project owner with `proven-trust-r6.tar` through the authenticated project conversation. The bundle contains the policy, public Sigstore roots, installer, downloader, instructions and checksums for [this signed revision](https://github.com/hculap/Proven/tree/64916fd78fb5caae1594e6f947affdd383a748bf). Its SHA-256 is `c2965108a70089f71e654fca29b279c603c4c72e122b9d5c96949120d833771e`, recorded separately from the [release authorization archive](https://github.com/hculap/Proven/actions/runs/50616100686/artifacts/17362127005).

Start in an empty private directory with the trusted tar. Set `NOTICE_SHA256` from the independent authenticated notice. Stop if that notice or the expected revision is missing.

```bash
set -euo pipefail
umask 077
printf '%s  %s\n' "$NOTICE_SHA256" proven-trust-r6.tar | sha256sum --strict -c -
tar -xf proven-trust-r6.tar
TRUST="$PWD/proven-trust-r6"
(cd "$TRUST" && sha256sum --strict -c SHA256SUMS)
```

Follow the [installation commands](../../../release/README.md#install-from-a-trusted-release-notice) in the verified bundle. Download without credentials and install offline. The [versioned quickstart](https://github.com/hculap/Proven/blob/64916fd78fb5caae1594e6f947affdd383a748bf/docs/sdk/USER-GUIDE.md#run-hello) covers the loopback request, shutdown, checked build and standalone application. Recheck the trust inputs for each release.

## Measured intervals

The installation and diagnostic jobs use separate clean environments. The table shows single observations in seconds, rounded from [the raw clocks](timings.json). The first proof is included in project creation through the first correct response. Compiler bootstrap is recorded separately.

| Observation | Seconds |
| --- | ---: |
| Public download on the installation host | 63.285 |
| Installation and verification | 44.037 |
| Creation through first correct response | 162.932 |
| First proof through publication | 145.940 |
| Build command | 158.633 |
| Repeated build command | 160.007 |
| Edit through actionable diagnostic | 122.978 |
| CLI on that diagnostic input | 122.965 |
| MCP on that diagnostic input | 130.791 |
| Repair through check | 124.947 |
| Restored proof command | 154.182 |
