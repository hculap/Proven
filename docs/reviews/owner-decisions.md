# Owner decisions for the first Proven baseline

The project owner answered three review questions in the implementation
session on 19 December 2026. This record identifies the scope of those
answers. It grants no permissions to change a later policy. The original
PRD and backlog at `b2197f319872420d25a995afd0b5db1ecdd0af6f` remain intact.

## Domain and dependencies

The owner replied “I approve this model and its stated dependencies” to
the initial A01 / B04 review of [§09](../../Proven-PRD.md#09-formal-inventory-specification).
The reviewed logical signatures are pure `reserve(stock, id, quantity)`
and `get_inventory(stock, id)`. Each returns the decision and both stocks.
The two u32 fields denote natural numbers from 0 to 1,000,000 inclusive.
Valid ID and quantity domains are respectively 1–65,535 and 1–1,000,000.
Invalid fields are rejected before the domain. Neither membership in
{1,2} nor sufficient stock is a premise. An unknown product or an excessive
order preserves both fields. Success debits the quantity exactly, including
depletion to zero, and leaves the other product alone. All reads preserve
both fields. This review includes the §09 witnesses, V01–V10, the shared
Step definition and induction using those rules. The implementation and
its dependency graph must still demonstrate this meaning.

## HTTP precedence

For F06, N03, T05 and T07 the owner replied “Approve these interpretations
and keep all other PRD rules” to the four cases below. See the separate
[technical review](wire-technical.md) of §§05.2–05.3, 08 and A.1.

* A receive timeout with the request incomplete preserves stock. A send
  timeout after commit retains the debit. Repeating the request is a new
  operation.
* A nonempty GET body returns 400 even when it exceeds 1,024 bytes.
* A repeated Content-Type returns 400.
* Percent escapes return 422 without decoding, including escaped literals.

## Distribution

The owner selected MIT for the new Proven code and example under N07.
Upstream software and notices retain their terms. See [LICENSE](../../LICENSE)
and [NOTICE](../../NOTICE).

These decisions do not certify a source revision, approve an extension
overlay, replace technical tests or grant release acceptance.
