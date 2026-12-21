# R9 native application evidence

Independent review of R9 source `eb28db19e760a4a5729c2cd87b154959b521aa1c`. The captured examples support SI01–03 within the scope below, the original base G2 behavior and the listed G3 and G7 checks. No release or trial approval follows.

## Inputs and trust boundary

All runs are attempt 1. I used the supplied acquisition pins as external inputs. I rehashed each archive and its regular members, matched the restored tree, and compared the input lists with Git. The six candidate jobs used the same 3,545 files, list SHA-256 `c6187321048f0ab6b07609075fe800ac17dba5cab8bf30267a385369405f81db`. The additional Hello observer used `fa88259764b9e5a96d202e7cf12e391ec33c8bff` with the same corpus and the original sample receipt. I read data only. I did not repeat authentication against GitHub or execute archived programs.

| Evidence | Run | Measurement SHA-256 |
| --- | --- | --- |
| M3 | 50800249794 | `839a0eeac4ac13d7cfe86e945ea65992c5c7cec809d55511471edfcee6ff21f0` |
| Samples | 50800249767 | `04fcb9ed7424849306789aca65cf9c766a431cd1e62fe981796f7ab3ded69312` |
| History | 50800249698 | `14705e97401747be0278b98282eb8ce11eeee143ba07f206bf3c3576dbef379f` |
| Member names | 50800249768 | `7137931e0744dd82a31d482b400a9b879ab58d0db6ab086ff970566f639622bb` |
| Path order | 50800249838 | `ef53846310c2a0c9c8bf86762d80d4906f001e66c8e7d81ab8df8a03371e8a32` |
| Hello observer | 50802437334 | `e6b977fd277f26e2701f5cc839e25eef6c416ed1ccb2c8f6f93fcabd8802bd69` |
| Sensitivity | 50800249793 | `06b3cabf1ea94f32117b489b4e3a9c1a5f4b466f057f5325aefc7c1f6f6cab3d` |

The [evidence map](review.json), SHA-256 `cde0dd87cd3b5912a37e3caac7ef51018be48f063aa1a687130358cdb0ee8df4`, records archive, compiler, graph, executable and source identities, operation mappings, formula locations and observations. Each positive program links 11 executed Rattle actions to its application theorem, body, verdict and identical published ELF. I matched the plans against the local sandbox spawns, source digests, compiler, test receipts, logs, XML and observed process identities. Upstream library reuse was explicit. The native tests used separate invocations.

## SI01 and SI02

The owner's decision in `docs/reviews/owner-decisions.md` lines 46–60 covers the intent at `5a6e00d2efa708ff7462b4469e13e8ed6258f393`. The 257-byte identifier interpretation follows `docs/reviews/r7-member-names.md`. I compared mapped assembly bytes with the source fixtures, including imports, contracts and typed witnesses. Each application serves its own exact OpenAPI bytes without a business state change.

**Inventory.** `examples/inventory/specs/Contract.antt` lines 1–56 and generated `app/specs/Lib.antt` lines 69–222 and 672 specify bounded stocks, health true, reads and reservations. IDs 1–65,535 and quantities 1–1,000,000 reach the domain. Invalid fields make no call. A read returns the exact stock or 404. Unknown IDs and insufficient stock give 404 and 409 without a write. Success debits the selected product once and preserves the other. I recomputed 181 independent anchor rows and 40 attached reads. From (10,4), ID 1 quantities 9, 10 and 11 leave 1, 0 and 10. ID 2 quantities 3, 4 and 5 leave 1, 0 and 4. `specs/Witnesses.antt` provides 12 separate seed traces and one arbitrary valid state (0,1000000). The latter carries no reachability claim.

**Hello and Echo.** Neither changes state. The literal `Hello, world!` matched both sample and supplementary observations, including nine observer exchanges covering field, path and method errors and recovery. Echo preserved the nested Probe, exact signed and unsigned integers, optional revision, ready/busy mode, lists up to 4 and 64 items and text through 256 decoded UTF-8 bytes. I checked 218 non-schema exchanges, including 50 accepted, against the independently parsed request values. The wire report retains `UNVERIFIED` for proof status. Typed evidence comes from the linked program.

## Original protocol and G7

* **T02 and T06.** Both rounds of 103 declaration, assembly, body and policy cases matched. Repeat generation agreed. The three documented operations, 21 examples and OpenAPI 3.1.0 schema matched the reference, embedding and HTTP bytes. The capture records validator 0.9.0 and description and range tamper denials.
* **T04, T05, T07 and T08.** I independently parsed all 2,986 complete T04–09 responses and reconstructed state. `m3/wire` records the 11-step journey and readbacks, 172 boundary vectors, 144 POST split positions and separate timeout, interruption, pipeline and disconnect checks. The instrumented T08 program records 30 reserve entries and 74 selected reserve refusals with zero entry. Two pressure sends used a separate executable. Readbacks showed stock 10 → 7 → 4.
* **T09 and N04.** The same process handled 1,000 requests with one listening socket before and after. The model gave 600 reads, 14 successful writes, 186 conflicts, 100 unknown and 100 invalid, ending at (0,0). A separate last-unit contest gave 200 and 409, stock (0,4), then restart (10,4).
* **U01–U04.** The mapped plans, local proofs, direct arguments and dispatch receipts bind the shared theorem. The history capture starts with byte-identical generated trees. One Inventory insertion and two Echo insertions retained old matched operations and handler sources. All 218 earlier Echo exchanges matched byte for byte. GET and POST on the new shared path remained distinct. All 31 path-order exchanges agreed and a reversed parameter binding failed the theorem audit. The 29 member-name observations include 11 labeled `OBSERVED` for wider names. The responses matched the approved rule, including 1,024 and 1,025-byte body boundaries.

## Controls and limits

Sensitivity rebuilt unchanged Inventory and Echo to the same executable digests and recorded 21 and 219 exchanges respectively. I matched each of 14 isolated edits to the pinned cases, paired failed theorem actions and raw diagnostic. Contradictory bounds and exclusion of exact stock failed the argument obligation, with seven and three additional caller goals. Removing the unknown branch failed the decision clause. Other failures cover witness linkage, balance, induction, rejection, stuttering, omitted route, wrong handler or argument, unauthorized writes and removal of the shared theorem. These provide scoped T03 and T08 evidence.

For **SI03** the three application trees, selected controller files and 14 generated files per project agree with the reviewed R9 reference `3569861804e7c3dd5fc952a5991e88e100946491`. The original seven controller and two generated changes per project remain visible. Only Cargo.toml and Cargo.lock differ from signed R8 within the selected scope. I checked the separate `docs/reviews/r9-si03/pins.json` control records and recalculated their counterexamples. An exclusive threshold turns quantity 10 into a 409 refusal. An altered imported debit reports 4 for 3. The operator recorded exit 3 for both and local self-approval. These are clause comparisons. Host changes require separate review.

PRD A01–A06 still apply, including toolchain, hardware, Linux behavior, generator and integration assumptions. Guest records show Linux 7.0.0 on x86-64 with AVX2. HTTP, decoding and byte serialization remain tested. This review supplies no independent axiom audit, T10–14, installed SDK, Voting, full G7 or release decision.
