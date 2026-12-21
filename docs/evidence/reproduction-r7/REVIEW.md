# R7 Inventory base reproduction against the original PRD

**The second clean base qualification reproduced the canonical artifacts, typed claims, strict PR decision and executable.** Both runs also reproduce the N05 defect. The release reader requires identical input maps, which this pair does not have. Neither run supplies the missing extension replay. The recorded R7 T13 outcome is failed. I did not access participant material.

This is an independent offline comparison of the original base scope under `Proven-PRD.md` lines 265–273, 655–677 and 728–741. It supports the base part of N01 and sampled N02. N07 has source and distribution evidence with the limits below. T14, G1 and release acceptance remain open. Each report records `PR / base / native / PASS` and both release outcomes as `NOT_RUN`.

## Identities and independence

The common subject is `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. Both admissions identify Git tree `de36f94637edd057f76b9dbf5d2eb14c0efff0d8` with no candidate changes. The workflow bytes match across the two controllers and the subject. The two jobs have different build workspaces, invocations, challenges, kernels and operator records. Each was attempt 1. Both tickets have purpose `initial`. These are independently executed base qualifications. A successful Actions status applies to that workflow's scope.

| Evidence | A · [50646508453](https://github.com/hculap/Proven/actions/runs/50646508453) | B · [50742950640](https://github.com/hculap/Proven/actions/runs/50742950640) |
| --- | --- | --- |
| Controller | `8fecf7413ad33ff0c6328e4497876f7e4326e0e6` | `1a52b13c52926f85e5420f4a5e6f128225254ae6` |
| Measurement SHA-256 | `4955a5084d55062b1196e0dba82c3ef7e80e8f9d7fdccc8f80b17ad578aca6df` | `861699deb7fd6aa4c9c19e5d706e5e0efeb152587ff0af339e4231ffee996f6b` |
| Inner archive SHA-256 | `335c99008118be9bcf86317f4aa5fa6c857187a45422724cee66561e839d000d` | `8658665e2e3332328922b49bb0400402dba1464197fe5772e3ca41ec6a7d1f45` |
| PR identifier | `p-a1e94487b725b703d82ce729d42fcbb6` | `p-519f449ebdad47f4d900db2985685dda` |
| PR report SHA-256 | `b7d51ca7b893b389e64b78bdbde4a502e4bddc0a35228d778b920acba62e9090` | `1bc716727b5c7674a140c74c50b14c7019bf9e96704a4046825b297eb118bce0` |
| Production ELF SHA-256 | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |

I checked the supplied measurement pins, rehashed both compressed archives and verified every file against its authenticated `checksums.txt`. Each has 5,633 entries. All 2,813 files in each PR tree match the corresponding operator record. I also checked A's 24-file projection and five operator compatibility records. The cross-check uses the compact sorted file map with one final line feed for compatibility inventory hashes. In-report input map hashes use compact sorted JSON without that line feed. `inputs.json` and `comparison.json` in this review retain the exact SHA-256 values.

Both jobs used the pinned checkout and fresh workspace procedure in `.github/workflows/qualification.yml` lines 53–117 and `toolchain/cli/prepare.py` lines 377–425. The supplied measurements and CI custody are trust inputs. I checked consistency with the archived records and local Git objects. I did not issue a hosted job, authenticate a new signature or rerun the compiler.

## N01 and the additional release condition

Below, `Q` denotes `evidence/cli/work/project/out/<PR identifier>` in the relevant archive.

- All 14 generated files match in A and B, including the embedded and published OpenAPI bytes. `Q/outside/T02/{generation,comparison}.json` also agrees after declaration reordering for IR and OAS. The SHA-256 of `Q/ir.json` is `81e5be4cbd4f833dd914280032b7c6e60fb5a0185c8ea3374c3ac03b9b4c8eff`. The SHA-256 of `Q/openapi.json` is `0b53bf9808c2cb376309a250346088bd079fe083dc86d26bc50ad4550f1dcf29`.
- Both reports have identical operation lists. The protected claims file at `toolchain/cli/inputs/claims/inventory.json` hashes to `cb2f4316702fc6f160f390a2604897baedaddbdbbd7024bf1ef588369c37a941`. I matched its 12 typed operation and property rows covering V01–V10 to each report and checked their dependency hashes. All 16 property rows agree when excluding only run-specific evidence references. Four HTTP content rows retain `UNVERIFIED` proof and passing tests. The observed paths remain in the originals. A04's environment revision differs.
- Each strict receipt binds the correct run, input map and tested ELF. T01–T12 have passing entries. The six mutation classifications agree, with only M-EXACT credited as a semantic kill. Test and mutation rows differ only in evidence references. See `Q/report.json`, `Q/strict/*.json`, the corresponding public and operator `final.json` digests, and `evidence/cli/qualification.json`.
- In each archive I reconstructed the input hashes of all 11 application actions from `Q/build/link/program/spawns.json`. All 11 ran locally without a cache hit and exited successfully. Ten used the pinned Rattle compiler. RattlePublish consumed the verdict. The bodies and theorem outputs feed the verdict. I matched the graph, actual output files, action rows, archived verdict, publication and live executable to `Q/build/link/engine.json`, the report and the strict receipt. The production ELF is 325,448 bytes, little-endian ELF64, machine 62. The action rows match exactly. Receipt identities differ as expected for separately issued invocations.
- The upstream evidence is shared. Each `Q/outside/T01/replay.json` records 51 reused actions and zero fresh upstream actions, anchored to the same M0 run `gh-50549998132-1` and compiler run `50527820481`. These jobs demonstrate fresh application proofs with pinned dependencies. They cannot establish two fresh toolchain bootstraps. See `toolchain/README.md` lines 194–213.

**Exact input equality fails.** Of 253 entries in each input map only `toolchain/settings` differs. I reconstructed both values using the ordered review record, image, revision, sorted MCP permissions and timeout in `tools/proven/src/host/policy.rs` lines 44–67 and 451–488. The full operator grants differ only at `image`. A04 independently records each image. The common image label is `ubuntu24/20261129.29.1`.

| SHA-256 | A | B |
| --- | --- | --- |
| Guest manifest | `028a079b7759fc522a937d18ceebf5c6afb1a57f02301684b799747ec563e93f` | `aca18d8efa8c60daf490b983d05bf148f02ea8c458d74cd6529662b9cd97e1b5` |
| Settings | `d017dcdf4ccaa461e853e8f4fb71874bbc161376866f0fef8788c310542549dc` | `d9a6e2fda83b4d796592eada5a7189d11eec9fe3b92c9fd124c1bf2442985d35` |

The authenticated `evidence/guest-image.jsonl` inventories have 24,884 and 24,901 rows. There are 41 A-only paths, 58 B-only paths and one differing shared row at `/etc/ld.so.cache`. The path lists and changed row are preserved in `guest-diff.json`. The separate repository cache manifests each list 10,682 entries, including 10,425 paths with different fetch UUIDs. Removing only the UUID component under the content digest matches every filename suffix and file hash. This diagnostic comparison leaves the raw pins unchanged.

The separate release reader at revision `b94480e6dd04a34b7237db77bba9234e9e7eb412`, `tests/release_views/chain.py` lines 126–137, requires complete input equality. The original N01 output comparison does not discharge that additional condition. Preserve the differences. No normalized input map was substituted.

## N02 and execution limits

| Per-run evidence | A | B |
| --- | --- | --- |
| Kernel | `7.0.0-1020-azure` | `7.0.0-1018-aws` |
| Logical CPUs, MemTotal in KiB | 4, 16,366,488 | 4, 16,078,392 |
| Full proof in ms from `Q/report.json` | 186,158 | 101,507 |
| Reported peak in KiB | 622,944 | 529,776 |
| Prove session sampled peak in KiB from `evidence/cli/prove.metrics.json` | 900,984 | 979,772 |

Both `Q/outside/T01/host.json` reports, `evidence/machine.txt` flags and the `evidence/guest.host` loader probe support Linux x86-64-v3 with AVX2. Both runner capacities are below the planning profile in PRD line 167. The report peak and process-session peak cover different scopes. Bootstrap and single-function recheck values are null in these PR reports. The timings are observations on different machines.

The private guest procedure clears the environment, isolates the network, enables loopback, uses read-only mounts, drops privilege and selects offline dependencies. See `toolchain/guest.sh` lines 6–21 and 60–67. Both `evidence/permissions.json` probes show only interface `lo` and loopback TCP and UDP sockets on IPv4 and IPv6. Those probes test permissions.

I separately checked the T04–T09 event streams at `Q/tests/independent/observations/T*/events.jsonl`. Each run has 514 matched launches, live executable observations, machine samples and controlled stops. There are 336 production, 177 instrumented and one pressure session per run. Each executable matches its own archived product. All 1,032 routine socket samples per run show the loopback listener at `127.0.0.1:8080`. Two additional pressure samples per run show that listener and a loopback peer. Each run has 2,984 ordinary exchange records and two competing-client records. Sampling cannot establish continuous absence of transient traffic or secrets. The isolation finding also relies on the reviewed launcher, synthetic fixtures, measured guest and trusted runner.

## N05 remains unmet

The supplemental offline observer checked both T11 policy archives against their respective T12 operator inventories. In each run all 55 expected diagnoses were captured. All 52 cases with exit 3 recorded zero candidate launches. Precisely 51 fresh refusal reports have **both input maps empty**. Four in-run failures have matching inputs and independent records. These are `conflict-test`, `open`, `survived` and `timeout`. The same 51 cases fail in both `N05-A.json` and `N05-B.json`. A separate direct pass matched all 3,434 member hashes in each policy archive. It confirmed the raw reports, map counts and diagnostic identities in `t11-views.json`.

A minimal witness in B is `Q/outside/T11/policy.tar.zst` member `captures/elf/raw/report/report.json`, SHA-256 `94794664e7004a0772227087a31a5b4364558179a2dd0f9f3114fae13c6bf3dd`. The controller retained the original production ELF and replaced it with the counts binary `c86802bfd4547183ece8f3f1eee00009634eb92bea7aa49fe643b39ddf609bf3`. The decision correctly refused with `ELF_MISMATCH`. Its empty maps cannot identify the substitution. Repeating the successful T11 classification did not resolve N05. At the shared subject, `tools/proven/src/host/presentation.rs` lines 742–775 use the default rejection report from `tools/proven/src/report/mod.rs` lines 85–145. A repair requires a fresh candidate and renewed measurement of the affected stages.

## N07 and remaining scope

The subject includes the MIT `LICENSE`, `NOTICE` lines 4–24, Cargo and validator dependency locks, compiler and library pins, an upstream notices collection procedure in `toolchain/m0/notices.sh` lines 5–22, reproduction instructions and `docs/ASSUMPTIONS.md`. I matched the authenticated source hashes and checked 211 non-trial base inputs as UTF-8 text without NULs. I checked the separate checker program and binding against `toolchain/cycle/acceptance.lock.json`. The exact selected source index is in `base-source.json`.

The qualification archives do not include a standalone distribution notices bundle. The distinct signed SDK descriptor and existing package review in `docs/evidence/sdk-r7/{descriptor.json,REVIEW.md}` cover distribution. The SDK and hosted source CLI have separate identities recorded in `comparison.json`. I did not independently verify the SDK signature, audit every transitive license, recreate the package or test an installation. The public reproduction instructions in `docs/operator/reproduce.md` and the separate release procedure remain relevant. No extension changes were replayed. A base-only comparison cannot convert a failed T13 trial into a T14 pass or confer release authority.
