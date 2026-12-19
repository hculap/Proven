# Proven

Proven is a proposed framework for building APIs in Rattle. The goal is to let an agent change a handler while the domain owner controls the business rules. The planned proof of concept will use AnTT to check whether the reservation logic in an in-memory inventory API satisfies those rules.

**Status — `NOT_RUN`**

The [requirements](./Proven-PRD.md) and [engineering backlog](./Proven-Backlog.yaml) describe the planned experiment. This repository contains documentation only. The server and CLI have yet to be built. No tests or proofs have run.

## Can a customer reserve the entire stock?

Yes. For a valid request and a known product, the reservation must succeed exactly when `quantity <= available`. Using `<` would turn away a customer who ordered exactly what was left.

Each example starts with stock `(10, 4)` for products `1` and `2`, respectively ([PRD §05.2](./Proven-PRD.md#052-http-profile-and-demonstrator-state)).

| Body of `POST /reservations` | Expected result | Stock after the request | Source |
| --- | --- | --- | --- |
| `{"id":1,"quantity":10}` | `200` · All requested units reserved | `(0, 4)` | [PRD §02](./Proven-PRD.md#02-problem), [§A.1](./Proven-PRD.md#a1-boundary-corpus-and-operation-history) |
| `{"id":1,"quantity":11}` | `409` · `insufficient_stock` | `(10, 4)` | [PRD §05.3](./Proven-PRD.md#053-data-grammar-and-error-behavior), [§09](./Proven-PRD.md#09-formal-inventory-specification), [§A.1](./Proven-PRD.md#a1-boundary-corpus-and-operation-history) |

## What would a proof establish?

The [proof obligations in PRD §09.1](./Proven-PRD.md#091-required-antt-claims) cover validation of decoded numeric fields, typed dispatch, reservation decisions, stock balances and reads. Stock must stay within bounds across any finite sequence of model steps.

Separate tests on the verified executable will check HTTP parsing, routing, JSON, and actual changes to process state. The proof does not guarantee response delivery, availability, or durability after a crash. See [PRD §09.2](./Proven-PRD.md#092-binding-a-route-to-a-proof) and [§10](./Proven-PRD.md#10-trusted-computing-base-and-limits) for the assumptions.

## Where to start

Follow the [backlog](./Proven-Backlog.yaml) and [agent instructions](./AGENTS.md). Reproduce the pinned toolchain first. Then check local TCP support and confirm that AnTT detects a deliberate contract violation. Keep the experiment isolated and listen only on loopback.
