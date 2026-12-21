# Independent SI03 review for Proven 0.1.7

**Ready for hosted qualification in the selected SI03 scope.** The clean subject `7dde37421827058d57ae24aa291c838d573a4dab` matches reference `37178295e2f00fc31d5c58f8a463b0dc26ef6a9a` on all selected application, controller and generator inputs. This is a technical assessment under `docs/POC-TRUST-SCOPE.md` SI03. It grants no permissions and issues no release, trial or semantic approval.

## Evidence checked

- The clean file manifest reproduced at `14522855ce1a4b545feb358f7c7e3782718d0126091d9ec75ef5cb338449d810`. All 3,365 tracked files had their Git blob identities under tree `483c0c1244a943ff13e2fb609c83dd53be8363ef`. The two reference projections and the signed R7 source projection also matched their manifests and trees. See `pins.json` under `subjectInputs`.
- The reviewed scripts ran offline in a private environment with read-only inputs. An independent standard-library reader checked the baseline trees against Git objects, compared all retained export pairs, checked 66 per-project export logs, reconciled source slices to the corresponding generated ranges and recomputed the report and predecessor identities. The count includes the separate prior and current signed R7 observations. The new exporter receipts record matching compiler identities and all 29 locked dependencies. These were retained host exports. No candidate executable or compiler ran in this review.
- The active package files in the selected closure change only the Proven version from `0.1.6` to `0.1.7` since signed R7 `7401ad6ebaa7fc51324fbec66a004ba59309ebcb`. Host and binding changes outside SI03 have a separate review. Both files under `docs/reviews/r8-host/` on the clean subject match the reviewed pair. See `pins.json` under `fromR7`, `REVIEW.md` and `pins.json`.
- `toolchain/ci/probe.py` pins the unchanged Inventory baseline, R8 reference and supplement `774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16`. Offline regeneration reproduced that digest and signed R7's reference supplement `87c0cc692a40b738d6a5607e73ee3042b75d913e753c0e7276e44aca244ba0da`. All prior supplement hashes and active baselines reconcile to the original `de28c482d2ff1cc4a87f7ca0156a68032f4d671f` source. The member-name decision and the 10,206-byte schema witness remain on the R7 transition.

## Comparisons

The Markdown and JSON reports for Inventory, Hello and Echo replayed byte for byte with the same run IDs. Only the invoking arguments and start and finish times changed in the process summaries. The clean subject was compared separately using the retained reference export pairs. Each result was `UNCHANGED` with a distinct subject digest. Counts and checksums come from `pins.json` under `comparisons`.

| Project | Application / controller / generated files | Supplied boundary examples | Editable scope |
| --- | --- | --- | --- |
| Inventory | 16 / 72 / 14 | 181 | Two reviewed handler bodies and the proof file |
| Hello | 10 / 69 / 14 | 2 | Proof file |
| Echo | 13 / 66 / 14 | 27 | No external grant |

These counts describe the supplied comparison inputs. The decision rests on complete byte and source-map matches within the selected scope. The original comparison still rejects nine cumulative protected changes, covering the framework guide, JSON reader, Cargo pair, three generator files, generated main and source map. The direct transition still rejects the two package changes. Both raw comparisons remain `UNRESOLVED` for semantic equivalence. The active reference and every prior reference match, with no change to application files or permissions. See `pins.json` under `cumulative` and `comparisons`.

## Adverse controls and remaining checks

The offline release tests passed all 20 cases. Three missing-input and two overlapping-root attempts each stopped before emitting a supplement. In separate private copies of the reference and clean Inventory inputs, all three semantic changes produced `REJECTED` with comparator exit 3. Their edits, protected paths, impacted dependency chains, witness outcomes and unresolved binding diagnostics matched the retained historical controls. The original comparison rights were unchanged.

- The exclusive boundary and self-approval edits affect V02 through `Decision → Branch`. Product 1, quantity 10 from stocks (10, 4) changes success 200 and stocks (0, 4) to refusal 409 and stocks (10, 4). The local approval was itself a protected addition.
- The transitive edit affects V03 through `Balance → Debit`. For quantity 3 at the same stock, the edited definition would report 4 reserved instead of 3 with identical final stocks (7, 4).
- These are clause witnesses. The unchanged generated source map cannot authenticate the edited contract. All offline comparisons explicitly leave proof status unassessed. See `pins.json` under `controls`, `pairDenials` and `tests`.

The protected run must still verify the current generated files, native proof and publication, CLI `REVIEW_DRIFT` refusals before any child launch, complete diagnostics and preservation of the positive run under `toolchain/review/qualify.py`. CI admission, installation and the release decision require separate evidence.
