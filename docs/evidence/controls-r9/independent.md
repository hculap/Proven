# R9 independent technical review of AIV01–AIV06

I found no material discrepancy in the conditional formal claims of `formal.md` (SHA-256 `05dbfdd5bebedcb8489438b5f99fa9b347668c40abe62d951802dd4f859857f6`). The conclusions below apply to [R9 eb28db1](https://github.com/hculap/Proven/tree/eb28db19e760a4a5729c2cd87b154959b521aa1c) under [the agent requirements](https://github.com/hculap/Proven/blob/eb28db19e760a4a5729c2cd87b154959b521aa1c/docs/POC-AGENT-SCOPE.md#L68-L99). AG05 also requires real consumer controls.

## Scope of the proof

In `acceptance/`, I traced `src/main.rt:813–841` through `proofs/Lib.antt:34–42`, `specs/Binding.antt:27–40` and `specs/Lib.antt:35–49`. The typed evaluator computes the answer. Its certificate relates the answer to independent conditions on permission and evidence. Authorization and display confer no proof, and a compiled artifact alone cannot qualify as an assessment. See [Decision.antt](https://github.com/hculap/Proven/blob/eb28db19e760a4a5729c2cd87b154959b521aa1c/acceptance/specs/Decision.antt#L1433-L1719) and the following line ranges in that file.

| Obligation | Independent finding and boundary |
| --- | --- |
| AIV01, 1386–1421 and 1585–1621 | Coverage selects a current witness per required claim. Authenticity supplies a derivation for the logged node and program. Soundness gives its meaning, transported along both equalities. The interpretation of the identifiers and the derivation remain trusted inputs. |
| AIV02, 306–333, 465–479 and 735–754 | Exact ordered protection and induction on dependency paths preserve the given roots and reachable nodes. A dependency omitted from both graphs escapes comparison. The host must independently resolve the baseline. |
| AIV03, 891–1023 | Ordered matching rejects missing or surplus rows. A proof claim requires a complete executed production result, proved status and a positive log identifier. Structural status cannot stand in for proof. The host must tie each claim to the actual full action. |
| AIV04, 368–418, 1354–1384 and 1423–1430 | Registered insertions use predecessor agreement, admissibility, unchanged old behavior, validator correctness, the new local contract and alignment in `framework/specs/Generality.antt:2605–2656`. Preservation covers earlier matches. A previous miss may become a match. Complete insertion history needs external authentication. |
| AIV05, 852–878, 950–988 and 1026–1348 | The checker compares scope, verdict, publication, executable identity and ordered role traces. Auxiliary runs have prescribed relationships to the subject. File measurement, faithful interning, actual execution and freshness remain host obligations. |
| AIV06, 550–834 | Each permitted step bounds effects and preserves the protected world. Refusal leaves the modeled world unchanged. Induction covers finite prefixes. Owner change requires separate evidence with distinct reviewers. Real grants, identities, confinement and actual effects need independent enforcement. |

## Independent evidence checks

I read the retained captures offline without running their contents. I checked archive inventories and reconstructed the following joins separately. Acquisition, the compiler and libraries, build preparation, digest identity, host, kernel, isolation and CI remain trusted.

* Checker run 50557174663 matched the staged protected sources and five uncached actions. The verdict consumed the program body and theorem, excluding the separate validation theorem. No axiom flag appeared in these spawns. The locked binding, verdict, publication, archive and exercise records identify checker ELF SHA-256 `c03208a2e5f3e77d53b816fb546c696f21be060dbebe512fa7d1609ead449a5d`. I checked 178 build vectors and 368 controller vectors from 50559339909. Six intentional acceptances illustrate hidden imports or insertions, false log attribution, source drift, unused subjects and replay.
* The seven R9 captures listed in `formal.md` yielded 33 application attempts. Sixteen reached a matching verdict and executable, and 17 stopped earlier. Run 50800249793 recorded 13 open goals and one rejected proof across the 14 changes. Run 50800249698 supplied three insertions and six predecessor refusals. These controls support the binding review. HTTP exchanges remain observations.
* From MCP 50800249702, SDK 50803165632 and developer 50807289345 I decoded 363 distinct requests. I matched all 39 proof and two standalone strict assessment records to the action and executable identities. The developer records include nine distinct proof-backed publications and none from warm checks. The failed, cancelled and superseded background jobs lacked verdicts and client publications. The changed-input display refusal provides no missing-checker credit.

## Remaining decisions and independence

The tested paths in `tools/proven/src/host/{gate,build,strict}.rs` need separate evidence for removal, replacement and loss of the decision on each applicable consumer, including background promotion and watched reload. Neither native nor public release was observed here. The fixed public roster in `Decision.antt:1035–1046` leaves detailed gate evidence and the additional developer eligibility condition to the external dossier. This review grants no AG05 closure, trial result, owner decision or release authority.

I am codex-review-exports, a separate reviewer on this project. The primary author disclosed implementation work. I previously contributed to export review and MCP evidence tooling and reviewed earlier records and R9 study inputs. I did not implement this checker, its acceptance proof, the generality theorem or the R9 host changes.

The retained source list has SHA-256 `7eb451b7c5d63dfded94f13a4b5d82969c57367007a06613c1f02e74acba0c62`. The private review script and result manifest has SHA-256 `aa595de996244a900fcc42ac6bebaf8a8d3ae5d72cf702a85665de444e4431ad`.
