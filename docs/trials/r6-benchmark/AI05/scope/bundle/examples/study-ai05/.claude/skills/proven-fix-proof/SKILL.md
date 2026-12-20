---
name: proven-fix-proof
description: Diagnose and repair a real Rattle or AnTT proof failure without changing the approved contract.
---

# Repair a proof

Use a reviewed snapshot and the failing run ID. Read `skills/proven-endpoint/references/languages.md` and `skills/proven-endpoint/references/diagnostics.md`. Limit edits to the permitted body or ordinary proof files.

1. Copy the verifier identifier, expected clause, context and locations from the current diagnostic. Preserve the raw log. Inspect protected definitions before interpreting the goal.
2. Compare the branch against the independent rule. A confirmed mismatch calls for a body repair. Otherwise look for a missing bound, a branch equality or a local lemma. A loop needs a maintained invariant and a termination argument where required.
3. Use a focused check while iterating. If a diagnostic is truncated, examine the recorded rechecks. Preserve unresolved entries. After three repeats, reduce the example and change strategy.
4. Rerun the complete verification sequence from `skills/proven-endpoint/SKILL.md`. Include the witness or remaining proof gap, revision and executable identity.

Stop on a semantic conflict or any need for a new assumption. Do not silently add an axiom, strengthen a precondition or remove a required observation.
