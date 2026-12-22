# Unverified preview in daily work

On 22 December 2026 at 06:36 UTC the owner was asked whether to change the PoC requirements to the following table and start building a preview without proof in `proven dev`. The table was in Polish. This is a translation.

| Stage | Limit then | Proposal |
|---|---|---|
| Preview after a save | 3 s with a full proof | 3 s without a proof, labelled "unverified" |
| Errors from `proven check` | 5 s | unchanged |
| Full proof | 10 s | 30 s, in the background |
| Release | only with a full proof | unchanged |

The same message said that a preview guarantees nothing and also shows code that the proof may reject a moment later, that the measured 0.3 s covered neither the generator nor `proven dev`, that the first build of a session took 24 s, and that the whole preview still had to be built and measured.

At 07:34 UTC the owner answered "zmien prd robmy jakxrstl na codzien bez dowodu ma buc jake tabeli!". In English, change the PRD, let us work as Rattle does, day to day without a proof, as in the table. The same message handed the remaining work from Codex to Claude.

The [preview scope](../POC-PREVIEW-SCOPE.md) with its [input digest](../preview-inputs.sha256) applies this decision. It follows the earlier additions in leaving the bytes of the PRD and of the [iteration scope](../POC-ITERATION-SCOPE.md) unchanged, because signed evidence, review baselines and frozen trial material refer to their digests.

Two readings are the coordinator's and not the owner's. The table names no separate limit for business logic, so LAT02 keeps its 10 seconds. The proof limit is applied to `proven prove --strict`, `proven build --strict`, `proven prove --background` and to the proof that `proven dev` runs behind the preview.

## A preview of any API

The question which edits a preview may run went to the owner the same day. A later message put it as one of the options for the next release, "R10 z podglądem dla dowolnego API", with this description. An own endpoint runs right away without a proof. The proof and the build still need an approval.

At 10:01 UTC the owner answered "zlo R10 z podem z dowolnefo api, zloz SDK potme msumy przj na main i na orfgizacj eprovenapi potem zkatulaizow storne glownya". In English, build R10 with a preview of any API, assemble the SDK, then move to `main` and to the `proven-api` organisation, then update the homepage. The same message says that the product has to be there for people.

PV05 and PV06 of the scope apply this answer. An installed SDK previews any source. The approval that a proof, a published executable, tests and reports need is unchanged.

## What the checker is told

The verified checker is unchanged. It still allows no stage except display unless the controller sends `isolated` equal to 1. Until now that meant that loopback was the only interface. For a reviewed installed SDK the value means that the machine satisfies the review. An operator's grant still needs loopback only, measured at every decision.

The difference stays visible. Replies on a machine with a network name it, the run records it, every report of that run repeats it, and the release adjudicator refuses the run.

## An ordinary Linux machine

Up to R9 an installed SDK refused every machine that has another network interface than loopback. Even `proven new` failed there. At 10:11 UTC the owner was asked whether R10 may run on an ordinary x86 Linux machine with a network. The question said that an application keeps listening on `127.0.0.1` only, that the proof is calculated the same way, that CI and approvals by an operator still need a machine without a network, and that this changes a recorded requirement.

At 12:32 UTC the coordinator repeated the question in the chat. "Czy mogę wydać R10 w wersji, która działa na zwykłym Linuksie z siecią, a po wydaniu zdjąć z gałęzi `main` w repozytorium Proven regułę wymagającą zaliczonego odbioru i przenieść tam kod?" In English, may I release R10 in the version that runs on an ordinary Linux machine with a network, and after the release lift the rule of the branch `main` in the Proven repository that requires a passed acceptance, and move the code there?

At 12:36 UTC the owner answered "tak". In English, yes.

PV07 of the scope applies this answer to ordinary machines.

## The branch `main`

The rule of `main` demands the check "Proven / reviewed-acceptance", which no candidate has passed. The same answer allows lifting it once R10 is published, so that `main` can hold the current code for people who read it or contribute. A commit on `main` is therefore no sign of acceptance. The acceptance conditions and the rule that protects release tags stay.

## A public candidate before acceptance

At 09:54 UTC the owner asked how to release as fast as possible, even at the price of later fixes in the code, and at 10:01 UTC ordered R10 with the message above. R10 is therefore published as a signed SDK candidate that anyone may use, like R7 to R9 before it. It does not meet LAT03 and LAT04. Its publication accepts neither the first PoC nor any missing measurement, and the acceptance conditions stay as they are.

Two separate technical reviews read the changed code and the new meaning of `isolated`. This record approves no trial, proof rule or compiler change.
