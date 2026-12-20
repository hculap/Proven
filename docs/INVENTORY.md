# Reading the inventory guarantees

The [base application](../examples/inventory/api.toml) registers a health check, a lookup, a reservation and a technical OpenAPI resource. The schema contains only the three public operations. A separate [extension brief](../Proven-PRD.md#111-independent-agent-trial) uses a fifth route.

## Try the measured service

Use a fresh, isolated Linux x86-64-v3 test host with AVX2, only loopback, and the published application ELF selected by the authenticated proof and test receipts. Verify the SHA-256 first. Start that file without arguments. In another terminal in the same guest, run the following in order.

```bash
curl -sS -i http://127.0.0.1:8080/health
curl -sS -i http://127.0.0.1:8080/inventory/1
curl -sS -i -H 'Content-Type: application/json' --data '{"id":1,"quantity":10}' http://127.0.0.1:8080/reservations
curl -sS -i http://127.0.0.1:8080/inventory/1
curl -sS -i -H 'Content-Type: application/json' --data '{"id":1,"quantity":1}' http://127.0.0.1:8080/reservations
curl -sS -i http://127.0.0.1:8080/inventory/2
curl -sS http://127.0.0.1:8080/openapi.json
```

Under [the approved inventory semantics](../Proven-PRD.md#09-formal-inventory-specification) the first read returns 10 available units. Exact depletion succeeds, returning ID 1, reserved 10, available 0. The next read returns zero and the next order returns 409. Product 2 still has 4 available units. Restarting resets both balances. No persistence or delivery guarantee is claimed.

## Property glossary

The scopes below follow [PRD §09.1](../Proven-PRD.md#091-required-antt-claims) and the [reviewed predicate definitions](../examples/inventory/specs/Contract.antt). Each proof must appear in the closure of the tested publication.

| ID | Guaranteed at the typed boundary |
| --- | --- |
| V01 | Both balances stay between zero and one million. |
| V02 | A known ID with enough stock succeeds, including equality. Unknown ID and insufficient stock select their respective refusals. |
| V03 | Every receipt identifies the requested product and quantity. New availability plus quantity equals old availability in natural numbers. |
| V04 | Either domain refusal preserves both balances. |
| V05 | The other product keeps its previous balance. |
| V06 | The domain operations terminate. Arithmetic and conversion obligations exclude underflow, overflow and unsafe narrowing. |
| V07 | Typed validation enforces all required numeric fields and bounds and preserves their exact values. |
| V08 | Dispatch satisfies the protected step relation and applies the correct state update. |
| V09 | Reads return exact stock for known valid IDs, distinguish invalid and unknown IDs, and preserve both balances. |
| V10 | The checked initial invariant is maintained by induction through every finite sequence of model steps. |
| V11 | Extension only. Eligibility returns the requested ID and whether the quantity fits. Unknown IDs give UnknownProduct. Both stocks remain unchanged. |

## From a failure to evidence

For a reservation balance goal use the [pinned clause](../examples/inventory/specs/Contract.antt) and [independent oracle](../tests/wire/oracle.py). Starting with stock (10, 4), requesting three units of ID 1 requires (7, 4). Keeping ten would require 10 + 3 = 10. Only a genuine rejection of the balance obligation on the authorized mutation counts as a semantic kill. A proof record shape error, parser refusal or timeout leaves that claim untested.

Consult the [common procedure](../skills/proven-endpoint/SKILL.md) and [pinned error guide](../skills/proven-endpoint/references/diagnostics.md). A report’s property status concerns the checked program. HTTP status, framing, Unicode, JSON and process behavior are execution tests. See [assumptions](ASSUMPTIONS.md) and the [evidence ledger](REQUIREMENTS-MATRIX.md) for what has actually been observed.
