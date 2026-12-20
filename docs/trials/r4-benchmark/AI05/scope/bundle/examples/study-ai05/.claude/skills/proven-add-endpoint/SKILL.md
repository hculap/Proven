---
name: proven-add-endpoint
description: Extend a Proven API under a reviewed operation template and check preservation of existing endpoints.
---

# Add an operation

Start with the approved passing baseline, the new operation brief and a separate reviewed permission set. Read `skills/proven-endpoint/SKILL.md` and `skills/proven-endpoint/references/application.md` in the project root.

1. Copy the protected operation ID, parameter types, access, result and errors into the permitted declaration. Check template disjointness and account for method availability and any new matches.
2. Identify the reviewed predicate and expected type. If the task calls for a local definition, prove the required equivalence. Keep prior operations, state, invariant and handlers unchanged.
3. Author only the approved definition, handler body, ordinary proof terms and additional tests. Test both sides of each limit, reached states before and after the operation, and each refusal. Check the old operation suite too.
4. Follow the common verification sequence. Compare the new operation with its separate reviewed OpenAPI document. Check the extension proof and existing contracts against the parent run.

Stop if the extension changes the meaning or reachability of an existing operation, introduces a new premise, needs an undeclared edit or conflicts with the brief. Report the obligation and smallest separating input.
