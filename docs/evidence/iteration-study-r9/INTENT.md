# Independent verification review of the iteration measurement rule

Reviewed by `codex-toolchain-review` on 21 December 2026 against `docs/reviews/iteration-intent.md` at `d5dadfbb71593b5e9b9f07364feb2c52d3388dab`, SHA-256 `eb441ca4ed4082e11fff135cb74db7e709b9549686015e62fda72d87a6cf273f`. The controlling texts are PRD §11, SI01–SI03 and `docs/POC-ITERATION-SCOPE.md`. The owner's separate decision is recorded in the intent document.

**I support this exact business rule for the measurement fixture.** On `GET /admit/{units}` a valid argument is an integer from 1 through 100 inclusive under the existing general-v1 numeric profile. The handler requires no further premise. It returns 200 with exactly one boolean field `allowed`. For the selected limit `L`, the true set is `[1,L]` and the false set is `[L+1,100]`. These sets are nonempty, disjoint and exhaust all valid inputs for each proposed limit. No state is read or changed. The read-only technical schema route remains independent of the business decision.

| Limit and role | True examples | False examples | Invalid numeric examples |
| --- | --- | --- | --- |
| 4 baseline | 1, 3, 4 | 5, 100 | 0, 101 |
| 6 edit | 1, 5, 6 | 7, 100 | 0, 101 |
| 8 repair | 1, 7, 8 | 9, 100 | 0, 101 |

At the threshold itself the field must be true. One above it must return 200 and false. A well-framed request matching this route with an invalid numeric capture must return 422 before invoking the handler. Keep separate cases for an absent segment, framing faults and wrong methods under the original wire rules. A newly served decision at 5 distinguishes the valid edit from baseline. A decision at 7 distinguishes the repair from the valid edit. The deliberate open proof at limit 8 has the same business relation as the repair and must yield an actionable rejection without a fresh publication. Never serve a prior decision as a new one.

This is the verification review of the proposed semantics only. It does not certify source code, a protected formula, the proposed compiler worker, an execution grant, an SDK, a latency measurement or a release. The implementation review must bind each view to its own protected definitions, imports, proofs, witnesses, operation and permissions, enforce the single approved proof fault and compare independent observations with the actual checked executable. Preserve separate LAT02, LAT03 and both LAT04 sessions and keep the original LAT01 exercise intact.
