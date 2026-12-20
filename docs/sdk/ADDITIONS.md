# Adding one operation to a supplied project

Use these rules only when your assignment authorizes a new operation on an existing project. Keep the original application working. The supervisor compares your files with the supplied project before every project command and again on submission. A refusal identifies a protected area. Restore that area from the original project and place additions in the appropriate extension point.

## Keep the existing definitions

- Preserve every supplied file. Keep all existing state files, handlers, instructions and available skills byte-identical.
- Keep the existing format, data profile, schema route, state type, crate, invariant and policy references. You may update the display title and version in `api.toml`.
- You may reformat TOML and JSON. Keep the full contents of each previous route, model, scalar, enumeration, binding, contract, property list and documentation example. Add new entries under distinct keys. Keep the old reserved names, test references, assumptions and the relative order of existing `evidenceOrder` entries.
- Register just the assigned operation. Keep its ID identical across the route, catalogue, bindings and any corresponding `bodies/ID.rt`. Keep the existing technical schema binding. Use the same unit test target and retain every previous test name. Add distinct names for the new native tests.

## Add code without rewriting previous declarations

Preserve the exact original bytes at the start of `specs/Contract.antt`, `specs/Models.antt`, `specs/Preservation.antt`, `specs/Imports.antt` and `tests/caller.rt` where these files exist. Append top-level declarations on new lines, starting in column one. Keep the old final newline. You can create a missing module from that list. Put additional permitted imports in the imports module. Add ordinary definitions or theorems to the matching specification module. Append test functions or helpers after the existing tests. Keep all existing imports and proof dependencies intact. Do not add a different state, rename old definitions, shadow an imported symbol or change the meaning of an old claim.

In `specs/Witnesses.antt` keep the previous declarations before `Coverage`. You can insert additional top-level declarations immediately before its type declaration. Preserve the existing `Coverage` type, the original expression and the signature of `witnesses`. To cover new cases, either append separate checked declarations or extend the expression with additional `×` factors. Use a single identifier or a parenthesized proposition for each additional factor. Keep comments outside these factors. Supply evidence for every factor. When the evidence term needs changing, preserve the previous premises and required conclusions.

In `proofs/Lib.antt` retain the original module header, prelude, imports and existing goal signature. Extra permitted imports may follow the supplied imports. You can adapt ordinary proof bodies and add proof declarations. Keep the original initialization and example obligations connected to the program.

## What a successful check means

These rules protect the original inputs during development. A diagnostic check does not establish semantic preservation or grant authority to execute the application. The operator separately compares the final definitions, imported dependencies, evidence and tests against the original project and checks the extension theorem and full-program verdict. If the assignment would require changing protected behavior, stop and identify the conflict and the independent review it requires.

## Separate rule for a proof-only assignment

The permission to extend a project never applies to proof-only work. Keep all other files byte-identical. In the editable proof file preserve the original module header, prelude, exact imports, alias bindings and goal signatures. Keep aliases available for qualified references. Do not bind a local variable, declaration or replacement tactic to an existing alias. Put ordinary proof declarations after the supplied imports. Use line comments. The controller checks the submitted file even if you have made no SDK call.
