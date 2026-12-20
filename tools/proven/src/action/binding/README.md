# Route and proof binding audit

The operator authenticates a project snapshot and its policy first. This
reader has no generator or application dependency. It parses the actual
generated source, metadata and proof edges before a build, and links that
projection to the independent linked-program audit afterwards.

## Inputs and sequence

1. Call `routes(api_toml_bytes, catalogue_bytes, binding_policy_bytes)`
   using the protected declaration, `policy/catalogue.json` and
   `policy/bindings.json`. Supply that projection and the exact declaration
   to `Authority`. Its `bodies` maps each approved `bodies/NAME.rt` to its
   lowercase SHA-256. Its `files` covers the complete tree of a trusted
   regeneration, including `app/`, `bindings.json`, `instance.json`,
   `ir.json`, `openapi.json` and `sources.json`. All keys are relative to
   the tree. Never compute the authority from the submitted output.
2. Use `audit(root, &authority)` for the production tree. For each
   separately authorized instrumentation variant call
   `audit_variant(root, &authority, variant)` with its own digests.
   Require success and keep the serialized `Receipt` under the run seal.
   A violation can carry the operation, source path and generated line
   in addition to its kind. The final byte comparison rejects any change
   outside the projected structural checks.
3. For extensions, separately audit each authorized earlier project's
   **production** generation. Supply those receipts oldest first to
   `current.check_history(&[&first, &second])`, excluding the current
   project. The reader checks the ordered insertion chain, historical
   keys, declarations, frozen bindings, proof applications and their use
   in the entry and dispatch clauses. The separate receipt comparison
   ties the predecessor metadata to those earlier projects, including
   the typed prefix and each preserved route, policy and handler body.
   Different projects may share a typed prefix when only a technical
   operation changed.
4. Require `receipt.check_program(&program)` on the unmodified return
   from `action::audit_linked`. Keep the fresh source map, measured
   actions, logs, verdict and program bytes. Revalidate each before use.
   The controller checks runtime and tool authorization, identity of the
   actual launched ELF and the independent checker decision.

A route receipt covers structural binding. The native full-program
verifier checks AnTT, including the theorem and operation instances.
The Rust generator, parsing boundary, proof projection and evidence
machinery remain trusted wherever outside those obligations. HTTP bytes,
JSON parsing, scheduling and process behavior still need executable tests.

## Local checks

```bash
out/input/rust/dev cargo test --offline --locked --lib action::binding::
out/input/rust/dev cargo test --offline --locked --lib action::binding:: \
  -- --include-ignored --nocapture --test-threads=2
```

The second command requires the retained snapshots named in
[tests.rs](tests.rs) under `out/input/rust/reports/` and
`out/input/g7-instances/projects/`. It verifies their pinned maps,
works with disposable copies and launches no generated application.
