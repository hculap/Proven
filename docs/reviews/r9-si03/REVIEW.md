# SI03 independent technical review of the R9 definition comparison

The corrected operator at `eb5548cfab7ca8c2fe2e011e9f71cec5191bd305` reproduced the expected decisions for Inventory, Hello and Echo. The earlier CI selector defect and incomplete dependency test are recorded below. This review covers the definition closure and offline comparison reports. It grants no permissions, proof status or release approval.

Reviewer `codex-oas_tests` independently read the immutable inputs and reviewed the comparison tooling. I previously contributed to earlier SI03 controls. I used a separate reader for the source, lock, mapping, decision, witness and report checks. I ran the trusted Python operators against data in isolated, read-only views with separate output directories. I checked the supplied exporter products and logs without executing any candidate or rebuilding its binary.

## Bound identities

The accompanying [pins](pins.json) have SHA-256 `1aed5ec07199c4898e56aab82dc73da7d9a7188102c57be996562f98703a13e6`. The file identifies the individual report subjects, inputs, tests, controls and earlier findings. Reproduction follows `toolchain/review/RELEASE-018.md` and the preceding procedures it references.

| Role | Identity |
|---|---|
| Original intent and reference | `5a6e00d2efa708ff7462b4469e13e8ed6258f393` and `de28c482d2ff1cc4a87f7ca0156a68032f4d671f` |
| Signed R8 source | `7dde37421827058d57ae24aa291c838d573a4dab` |
| R9 reference and independent reference copy | `3569861804e7c3dd5fc952a5991e88e100946491` |
| R9 supplement SHA-256 | `b5eedd7027fb2caaca1768c1c74e915bd47cfe70f53e76ad1c2a61c37312cd98` |
| Corrected operator source manifest, 3,522 files | `3c52b7932a55a9ccda519364042180d28fb1fbb259553d367a46dcfef3f3e3df` |

I matched full source file sets and content to Git objects for the signed R7 source, R8 reference and signed source, both R9 reference trees and the corrected operator. For older sources I checked the application, controller and retained Rust files relevant to these comparisons. I verified the original intent digest, every predecessor link and each application baseline against those inputs.

## Results

The 12 historical source and export pairs contain 72 successful exporter logs across the three applications and both passes. For each application and revision I compared the complete paired generated file maps, then checked mapped assembly slices and original bytes where the mapping exists. The R9 reference and the corrected operator have identical definition inputs. The operator comparison uses the R9 exports against that identity. A future source needs its own binding.

| Project | Application files | Controller files | Generated files | Example records | Writable application paths in the comparison |
|---|---:|---:|---:|---:|---|
| Inventory | 16 | 72 | 14 | 181 | `bodies/get_inventory.rt`, `bodies/reserve.rt`, `proofs/Lib.antt` |
| Hello | 10 | 69 | 14 | 2 | `proofs/Lib.antt` |
| Echo | 13 | 66 | 14 | 27 | None |

Counts and paths come from `pins.json` under `comparisons`. No application, example, grant or generated change appears between signed R8 and R9 in this closure. All three applications reported the original nine cumulative protected differences against the historical baseline as `REJECTED`, both changed package files against signed R8 as `REJECTED`, and the paired comparison against the exact R9 reference as `UNCHANGED`. The historical R7 member-name decision and schema checks remain in the chain. For each project all 36 report files matched the supplied third documented run byte for byte. Only the wrapper summary differed, in `argv`, `startNs` and `finishNs`. The separate comparison against the corrected operator has a distinct subject.

The two changed controller files were `tools/proven/Cargo.toml` and `Cargo.lock`. I checked the local package version change from 0.1.7 to 0.1.8 and the exact signal-hook 0.3.18 dependency with default features disabled. The lock adds signal-hook, signal-hook-registry, errno, windows-sys and windows-link. I independently checked their edges, source and checksums, compared the prior ordered package list after accounting for these edits, matched all 29 prior and 34 current cached dependency archives to the lock and verified the recorded Rust and Cargo digests. Both winnow 0.7.15 and 1.0.5 survive. These are identity and graph checks.

All 54 offline tests passed in the corrected view, comprising 6 developer release tests, 20 release-chain tests, 5 version tests, 8 refresh tests and 15 original offline tests. I also reproduced the supplement bytes, checked the full nested reports and observed five independent input layout refusals with exit 1 and no created supplement. They cover missing inputs, missing prior or new exports, overlapping roots and duplicate roots.

All three semantic controls returned exit 3 and `REJECTED`. From stock (10, 4), requesting 10 of product 1 changes success with stock (0, 4) to a 409 refusal with unchanged stock under the exclusive edit. The same change plus local self-approval still fails, with the additional path protected. The dependency path is V02 through Decision and Branch. For the transitive edit, requesting 3 still leaves (7, 4) but the edited clause would report 4 reserved instead of 3, through V03, Balance and Debit. Each control retains nine affected entries and the unresolved source-map link to the edited contract. These witnesses compare clauses without executing an edited program.

## Corrections and remaining limits

* At `5fd60a6a2e15fc04f55a81efb21205f76432ec4b`, the supplement digest and inventory pin were current but CI still selected the R8 reference. This combination could not establish the required R9 binding. Commit `2b2ef57aeff6ff6eb74efd9a100190a40cabac2d` corrected the selector and added the paired guard. I confirmed the three constants in the final operator.
* Early reports predated registration of `test_developer_release.py` in the operator identity. They remain distinct from the documented replays. The second documented operator still indexed the dependency test by package name, conflating two winnow versions. Whole-file checks remained in force. The corrected operator compares the full ordered list after removing only the specified additions. Its report subjects differ as expected. Earlier measurements were preserved.
* The isolated replay first needed additional read-only fixture mounts for the original offline tests. I restored the exact historical inputs and repeated that suite. A first independent lock reader also detected the duplicate package name. I checked packages by name and version and then independently checked order.

The R9 supplement selects a precise comparison reference. Direct changes remain visible. Hosted qualification must separately authenticate the selected release source, demonstrate actual policy denials and retain fresh proof, executable, test and decision evidence. This review cannot establish runtime cancellation, package installation, cache behavior, latency or formal correctness.
