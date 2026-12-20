---
name: proven-write-contract
description: Specify a Proven operation in AnTT, including effects, boundary witnesses and the mapping to its Rattle signature.
---

# From intent to a checked obligation

Obtain the operation intent, domain-owner decision and reviewed write scope. Read `skills/proven-endpoint/references/application.md` and `skills/proven-endpoint/references/languages.md`.

* Distinguish invalid representations, well-formed invalid fields, domain refusals and successes. Write the complete range, input types, initial invariant, read set and permitted writes.
* State a relation between the previous state, typed request, outcome and any next state. Cover both directions of the decision, every returned field and what stays unchanged. State arithmetic in mathematical values and prove the executable bounds separately.
* Give a concrete witness for each decision, plus nearby boundary examples. Check the premises and decision in AnTT. For a reachability claim, exhibit a finite trace from the actual initial state. Record independent expectations for the same inputs.
* Align each claim with its exact function, arguments, predicate, imports and tests. Verify the trusted definition independently of the submitted implementation. Use the common run sequence in `skills/proven-endpoint/SKILL.md`.

A draft specification is subject to review. Where examples disagree, show the smallest conflicting input and both outcomes. Stop for domain-owner and verification review. Never edit an assumed dependency, invariant or expected outcome to fit the implementation.
