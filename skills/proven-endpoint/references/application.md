# Application files

Start with the checked Hello project created by `proven new`. It demonstrates a complete constant operation including its unit test, invariant and checked example. A new application has its own intent, review and registry. The operator issues an exact, bounded execution grant for a reviewed snapshot. Writing a policy in the project alone is enough for an unverified preview in `proven dev`. It never authorizes a proof, tests or a publication.

## Declaration

Use `api.toml` format 2, wire `general-v1`, title, version, optional state type and a separate OpenAPI path. Give each public route a unique lowercase operation ID. Use `get` or `post`, a literal template, path and query tables, optional named body, named success model `ok`, an optional error-to-status map and `access`. Register the reviewed `contract` for each operation requiring one. A GET is read-only. Only a POST with transition access may commit. Keep technical operation `openapi` out of the public path list.

A field can name a scalar, enum or nested model. Here is a type declaration for an unrelated field collection.

```toml
[enum]
Mode = ["ready", "busy"]

[model]
Detail = { note = "string", enabled = "bool", marks = { list = "i32", max = 64 } }

[model.Probe]
text = "string"
active = "bool"
delta = "i32"
offset = "i64"
serial = "u32"
counter = "u64"
mode = "Mode"
revision = { optional = "u32" }
samples = { list = "i32", max = 4 }
detail = "Detail"
```

Path and query fields must have scalar types. Only a query can be optional there. Named integer ranges use `base`, `min` and `max` in a scalar table, with both limits inclusive and representable. Values remain exact throughout conversion to i32, i64, u32 or u64. Optional means omitted. Explicit null and unknown properties fail validation. Reject duplicate decoded keys. Strings use UTF-8, at most 256 decoded bytes. Allow at most 8 nested containers, 64 list items and each field’s smaller declared maximum. Reject fractions, exponents, out-of-range values and redundant leading zeros.

Use an HTTP/1.1 origin-form request, CRLF and one nonempty Host. POST requires a decimal length and JSON media type. Keep headers within 8,192 bytes and body within 1,024 bytes. Do not send a GET body, transfer encoding, pipelined requests or percent-encoded path segments. An invalid request cannot reach the domain. The receive and send phases have separate five-second deadlines.

## Checked definitions

* `policy/catalogue.json` records format, profile, wire, crate name, contract access, required properties per operation and reserved names. `policy/documentation.json` supplies reviewed schema examples. `policy/unit.json` lists the exact Rattle test targets and qualified names.
* `policy/bindings.json` supplies the invariant name, operations and evidence order. Every binding declares tests and assumptions. Use kind `constant` with an exact response for a no-input stateless literal, `schema` for the technical route, or `handler` with a named decision type, success constructor, error constructor per declared error and named clauses. A transition also names an outcome struct with `decision` and `next`. A clause lists `id`, AnTT `predicate`, ordered `args` and required `properties`. Preserve every behavioral clause. A derived invariant can additionally be marked as a consequence.
* `state/TYPE.rt` supplies the application’s state type and total `initial` function. A stateless service uses `EmptyState`. The compiler assembles declarations before handler bodies. Inspect generated files read-only.
* `bodies/ID.rt` contains only a braced function body. For general-v1, a stateful handler receives the state value `s` and all handlers receive a borrowed `a: &Args_ID`. Path and query members retain their names. The body is member `r`. In a clause use `a` for the logical arguments and `result` for the returned decision or outcome. No stateful hook may bypass dispatch.
* `specs/Contract.antt` defines the seed, invariant and independent predicates. `specs/Witnesses.antt` proves coverage with concrete admissible inputs and results. For handlers, supply the relevant imports, mathematical `model_ID` and proofs `model_rule_ID`, `model_unique_ID` and `model_reply_ID` under `specs/Models.antt`. Preserve the existing history and extension obligations. Check the per-handler result, typed reply and state preservation on every admissible input. For changed access or a new state type require a separate project review.
* `proofs/Lib.antt` provides ordinary proof terms for actual generated needs. `tests/caller.rt` provides application unit checks. Include direct model witnesses, actual calls, independent negative requests and tests on the verified executable.

The declaration and contract files are protected after review. Work only in an explicitly authorized new project or extension area when authoring them. Use [the review and verification sequence](../SKILL.md) before relying on any result.
