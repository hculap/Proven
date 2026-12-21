# Iteration measurement intent and process authority

## Approved measurement operation

On 21 December 2026 at 17:04 UTC the owner answered “Zatwierdzam tę regułę do pomiarów” to the operation below. This is the SI01 intent decision before implementation. This application is separate from the four-route inventory, T13, Voting and the independent AI task briefs. It tests a real business rule for LAT02, LAT03 and both LAT04 sessions.

GET `/admit/{units}` takes one integer in the inclusive range 1 through 100. Use the approved general-v1 numeric profile. The operation reads the validated argument only, never reads or changes application state and has no additional precondition. Return 200 and `{"allowed":true}` exactly when units is at most the reviewed limit. Above the limit return 200 and `{"allowed":false}`. Reject an invalid number with 422 before invoking the operation. Other transport, method and path errors follow the existing wire rules. The technical OpenAPI operation returns the generated schema. Neither operation commits state.

| View | Limit | Outcomes at and around the limit |
| --- | --- | --- |
| Baseline | 4 | 3 and 4 allowed, 5 denied |
| Edited | 6 | 5 and 6 allowed, 7 denied |
| Broken | 8 | Same business relation as repair. An open proof must block publication. |
| Repair | 8 | 7 and 8 allowed, 9 denied |

At each valid view 1 is allowed, 100 is denied, 0 and 101 are invalid. The independent observer selects distinguishing requests. Each view needs a separately checked source set, approved bindings, protected claims, non-vacuity witnesses, signed policy and independent review of the actual implementation. A deliberately broken edit is restricted to the registered proof site. HTTP bytes are tested. The input interpretation, frontend, proof kernel and libraries, build isolation, system and operator remain in the trust boundary.

## Additional warm process

At 17:05 UTC the owner selected option 1, “Tak, dopuść dodatkowy proces po niezależnej weryfikacji”. The proposed additional persistent Rattle process may be built and evaluated. The signed SDK must retain the original pinned compiler and leave the upstream checkout intact. Require separate identification, source binding and independent trust review under SDK01 and PRD §11 before use for acceptance.

Every changed program still needs executed native verification of all required claims, the complete program verdict and checked ELF publication. No prebuilt result for an edit, prior proof verdict, diagnostic cache, reused step output cache or provisional executable can replace these actions. Preserve the existing checks and all [time limits](../POC-ITERATION-SCOPE.md). This decision does not approve any as-yet-unreviewed implementation or release.
