# R8 independent application review

**Scope.** I checked the three source applications at `7dde37421827058d57ae24aa291c838d573a4dab` against the [reviewed operation intent](../../reviews/intent-v1.md) and [trust criteria](../../POC-TRUST-SCOPE.md). I found agreement in the reviewed declarations, formula links, examples and measured service behavior. The [operation map](input-output.json) records the inputs and results. I read the original measurements offline without executing any captured program. This review by `codex-oas_tests` grants no permissions or release authority.

## Identity and evidence boundary

The [owner's decision](../../reviews/owner-decisions.md#expanded-operation-intent) covers the specified semantics at `5a6e00d2efa708ff7462b4469e13e8ed6258f393`. I matched those bytes to the candidate and applied the separate [profile review](../../reviews/intent-technical.md). Inventory keeps its flat JSON rules. The two stateless examples use the general profile. The decision does not certify the implementation. The map distinguishes the intent source from the later checked source.

| Measurement | Files checked against the archive ledger | Evidence in the map |
| --- | ---: | --- |
| [Inventory M3](https://github.com/hculap/Proven/actions/runs/50761926433) | 2,347 | `dossiers.inventory`, `inventoryControl`, `wire.inventory` |
| [Samples](https://github.com/hculap/Proven/actions/runs/50761926584) | 200 | `dossiers.hello`, `dossiers.echo`, `wire.echo` |
| [Predecessor exercises](https://github.com/hculap/Proven/actions/runs/50761926618) | 449 | `history` |
| [Hello wire observation](https://github.com/hculap/Proven/actions/runs/50764045897) | 28 | `helloBoundary` |

Counts in `measurements` exclude each ledger. I checked the compressed archive digests, all member digests, the expanded files and the original source manifests against Git. The first three jobs used the same 3,365-file manifest, SHA-256 `14522855ce1a4b545feb358f7c7e3782718d0126091d9ec75ef5cb338449d810`. The Hello observer ran at `b94480e6dd04a34b7237db77bba9234e9e7eb412`. Its independent input manifest, wrapper, unchanged corpus, samples receipt and live listener digest link it to the original Hello ELF.

I reconciled seven builds. These comprise the three applications, two Inventory observation variants and two history applications. For each, the plan matched 11 uncached sandbox program actions including the body, theorem, verdict and publication. The verdict, published ELF and wire subject agree. The tests bind the program receipt and invocation to a separate successful invocation. I checked 30 test build actions and four runner or XML actions per build against the raw execution logs, suite inputs, logs and XML. The 51 upstream reuses in each build job's receipt are library reuse. The local program and test actions checked here recorded no cache hits.

## SI01 operation and example checks

The map's `reviews` section names the domain, assumptions, declaration, preconditions, errors, state effects, formula locations, imports and examples. I compared every captured assembly slice to the supplied source. The `dossiers` section gives the generated roots relative to each archive's evidence directory. Under `service`, line numbers refer to `app/src/main.rt`, `app/specs/Lib.antt` and `app/proofs/Lib.antt`. A technical OpenAPI route for each project returns that application's schema without reading or changing the domain state.

| Project | Routes including OpenAPI | Source slices | Reviewed examples or checks | Production ELF SHA-256 |
| --- | ---: | ---: | ---: | --- |
| [Inventory](../../../examples/inventory/api.toml) | 4 | 10 | 181 | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |
| [Hello](../../../examples/hello/api.toml) | 2 | 5 | 2 | `a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc` |
| [Echo](../../../examples/echo/api.toml) | 2 | 8 | 27 | `f885cb5edcc469d1e0f17a786bebeb26dd5d2c5ea640c0fb48206d3ff2281801` |

**Inventory.** Health returns true. Reads preserve both stocks and return the ID and exact quantity, including zero, or 404 for an unknown valid ID. The reserve domain admits IDs 1–65,535 and quantities 1–1,000,000 independently of membership and availability. Unknown IDs give 404 and insufficient stock gives 409. Both preserve both stocks. On success the old stock equals the new stock plus the requested quantity over the naturals. The other item stays unchanged. Invalid fields select no business call.

I independently recalculated the 181 [anchor rows](../../../toolchain/review/anchors/inventory.json) and 40 before or after reads across ten rows. From (10,4), ID 1 with quantities 9, 10 and 11 leaves 1, 0 and 10 respectively. ID 2 with quantities 3, 4 and 5 leaves 1, 0 and 4. These examples start independently. The six cases appear in the model and typed witnesses. The M3 T05 and T08 exchanges from that seed cover five of them. The ID 2 quantity 3 observation here is a typed witness.

The `inventoryControl` entries reconcile 103 T02 cases and the two generated output trees. T06 agrees on the three documented operations and the generated, embedded, served and independent reference bytes. I rechecked the malformed and boundary suite records against the independent roster and parsed all 2,986 complete T04–T09 exchanges. I separately recomputed the admitted reads, transitions and before/after state, including the readbacks after a disconnect and two send timeouts. The second send timeout starts with 7 units of item 1 and leaves 4. T09 includes 1,000 sequential requests, two competing orders for the last unit and a restart at (10,4). The competing replies admit one success and one refusal. Their arrival order is immaterial.

**Hello.** The reply is the literal `{"message":"Hello, world!"}` without a state effect. I checked the two sample-worker responses and nine separate observer exchanges, including empty query, unknown and repeated fields, method errors, schema, wrong path and a subsequent successful read.

**Echo.** Accepted Probe and nested Detail fields retain their exact values, integer widths, list order and omitted revision. Null is invalid. The independent checks cover signed and unsigned boundaries, decoded UTF-8 length through 256 bytes, lists through 4 and 64 items, boolean types and the two allowed modes. The 218 HTTP vectors include 50 valid inputs. Two further reads matched the complete schema bytes. The history exercise replayed the same 218 request and reply pairs byte for byte.

## SI02 witness and program links

The [Inventory witnesses](../../../examples/inventory/specs/Witnesses.antt) check initialization, 12 histories from the initial pair, and a separate invariant state (0,1000000). The latter shows maximum-stock depletion without claiming reachability from the seed. Histories cover both items, equality, insufficient and unknown cases, invalid fields and a read after depletion. At generated spec lines 220–229, induction preserves the invariant over the same Step relation. Coverage and its proof start at lines 269 and 290. The proof module consumes both statements.

The [V06 source](../../../toolchain/cli/inputs/clauses/inventory.txt) at line 12 binds the total Rattle function `inventory::reserve` at generated main lines 121–122. Guards at 135 and 145 precede subtractions at 138 and 148. The dispatcher calls the handler at 188. The selected arm at 518 invokes the dispatcher. Its effect reaches the serving loop at 705. Lines 706–707 replace state only on commit, before rendering and sending. The host Rust reader checks evidence. The verified application logic runs in Rattle.

The [Echo witness](../../../examples/echo/specs/Witnesses.antt) checks initial validity and a concrete admitted Probe with its exact response. The [Hello witness](../../../examples/hello/specs/Witnesses.antt) checks the initial state and Welcome. The generated constant definitions cover Hello and health separately. Each program consumes the shared U01–U03 instantiation. The U04 exercise retained prior operation projections through one Inventory insertion and two Echo insertions. It also rejected missing and substituted predecessor evidence. Its 15 and 228 exchanges respectively are fixture observations.

## SI03 independent comparison

Against the [R8 reference](../../../toolchain/review/RELEASE-017.md) at `37178295e2f00fc31d5c58f8a463b0dc26ef6a9a`, the selected application files, controller files, permissions and all 14 generated files per project agree. I reconciled the three current summaries and their predecessor comparisons with the external offline review, identified in `si03`. Each project retains nine cumulative protected differences against the original baseline. The direct transition from signed R7 changes only the two Cargo version files in the selected comparison. Those unadjudicated raw comparisons still say `UNRESOLVED` and `REJECTED`. The separate [host review](../../reviews/r8-host/REVIEW.md) covers changes outside that comparison, including the response binding reader. I compared its before and after inventories to Git. The R7 schema witness retains the historical reader hash.

The offline comparator rejected each protected edit with exit 3. Making the first item's threshold exclusive would change an exact debit of 10 into a 409 refusal with unchanged stock. A local self-approval could not permit that edit. Changing the imported debit predicate would report 4 reserved for a request of 3. The `semanticDenials` records include the dependency paths and unresolved bindings. These are counterexamples over the clauses. No candidate execution supplied those hypothetical outcomes.

## Limits

The typed claims rely on [A01–A06](../../../Proven-PRD.md). HTTP, decoding and byte serialization remain formally unverified. This review covers the named source fixtures, positive witness checks and offline comparisons. The isolated sensitivity controls, protected qualification, installed SDK, fault controls, measured trials and release gates require separate evidence.
