# General dispatch proofs

[Generality.antt](specs/Generality.antt) is the shared AnTT module for
[G7](../docs/reviews/sdk-v1.md#required-antt-theorem). It proves properties
of a typed dispatch plan. A release must also connect each program to an
instance, verify that program, and compare the executable and proof inputs
independently. The standalone development check provides no release verdict.

## What the public theorems establish

| Export | Inputs | Result |
| --- | --- | --- |
| `U01` | Catalogue, any finite list of enabled keys, `WellFormed` | `Coverage` of `build`. Every declared position has a binding. Every matching binding has that position. Every binding has a source. The normalized operation name identifies the exact target. |
| `U02` | Well-formed declaration, pointwise validator proofs, arbitrary handlers, starting state and command | `SafeSelection`. The chosen target agrees with `Hit`. The allowed methods have exact membership and no repetitions. Every valid request reaches the designated handler unchanged. Missing paths, unavailable methods and invalid fields cause zero domain calls and zero commits. |
| `U03` | Initial invariant, independent specification, validator proofs and local handler proofs | `Composition`. Every dispatch from an invariant state satisfies `Step`. Every such step preserves the invariant. For every finite list of commands, `run` constructs a history. Induction proves the invariant for every history admitted by the specification. |
| `U04` | Any split of the original declaration, a fresh admissible row, its local proofs, unchanged local behavior on the old keys | `Extension`. Both instances, the new binding, preservation of existing matches including invalid requests, exact growth of the allowed methods, new matches, remaining mismatches, and unchanged behavior on unrelated paths. |
| `historical` | Separately typed frozen and restricted revisions, an embedding, local agreement proofs, and the extension inputs | `Historical`. The reconstructed old plan, selection, validation, actions, observations and histories agree with the frozen project. The upgraded program preserves matching commands under the embedding. |

`instantiate` transports U01–U03 to a concrete plan. `instantiate-extension`
does this for both plans in U04. `historical` uses the latter and also checks
the original frozen revision through `checked-revision`. All three derive
plan equality by induction from individual row certificates.

## Declaration interface

`Application` supplies `Key`, `catalogue`, `Candidate`, `State` and the
key-indexed family `Outcome`. Each may be a project-defined small type.
The list of enabled keys is the finite declaration. The key type may have
additional constructors for extensions. Public order is an input to the
theorems. The adapter sorts operation IDs lexically, preserves source
spelling, and supplies path fields in template order. The proofs work for
any order, including the empty list.

`Catalogue.route` is the protected declaration. `Catalogue.exports` is the
actual typed signature table. A key indexes a single declaration, signature,
validator, handler and local contract. A `Signature` records the symbol,
contract ID, access mode, path and query records, optional body, success
schema and error-name/status pairs. Represent an absent contract ID by
`[]`. The schema resource is the technical key `openapi` with GET, no
inputs, an abstract empty payload, no domain calls and no state effects.
The document bytes can change independently when an operation is added.

Construct `WellFormed d ks` from the following data.

1. `Globals` checks type and contract namespaces, every declared type and
   all its immediate references, including types unused by any operation.
   The type table stores exact pairs of name and expanded shape. A named
   use `named name shape` retains both parts. Every use needs an index
   witnessing that exact pair. Finite expansions and unique definitions
   exclude unresolved aliases and cyclic declarations.
2. `Resolved` checks the grammar, direct type references and chosen
   contract, the precise ordered template fields, the operation symbol and
   the exported signature. The contract ID must also resolve to the
   protected formula and imports in the project policy.
3. `Compatible` compares each row with every later row. Show distinct
   normalized operation names and either `Separate` or different methods
   with equal templates, including parameter names and referenced types.
   `overlap-cases` constructs disjointness or an actual common path on
   legal templates. A nonempty parameter matches before validation.
4. The empty declaration takes `Globals`. A row followed by a tail takes
   the triple of its `Resolved` witness, `Each` pairwise witness over the
   tail, and `WellFormed` of the tail. `Each` uses a nested pair per item
   ending in `tt`. A concrete `Member` is a zero-based index and its
   lookup equality, usually `(i, refl)`.

The adapter checks closed TOML keys, version/profile pairing, parsing,
canonical ordering and registry identity against the protected source.
In the model GET and POST are the only declared methods. GET cannot have
a body. Only POST may write. Reads and writes require a named contract.
Every incoming method and split segment list is considered. Literal
segments use nonempty printable ASCII without slash, question mark, hash,
percent or braces. The framing profile handles percent escapes before
dispatch. Byte decoding and splitting remain tested.

### Symbols

The exact keyword table `keywords` is the sorted union of ASCII identifier
spellings from the following files at upstream
`3237c1496bb7566637d2bacf51c67d8c984d4e56`.

| Source relative to the upstream checkout | Entries |
| --- | --- |
| `rattle/compiler/syntax/src/keyword.rt`, lines 12–69 | `KEYWORDS`, including reserved entries |
| `antt/crates/antt-elab/src/token.rs`, lines 122–167 | `RESERVED` |
| `antt/crates/antt-text/src/show.rs`, line 2236 | `ROOT_WORD` resolves to `package` |

Use the same pinned words in the Rust checker. Test exact case for keywords.
An identifier starts with an ASCII letter, then uses ASCII letters, digits
or underscores. `normalize` drops underscores and folds capitals to ASCII
lowercase for collision checks within each namespace. Keep the original
ID in the declaration, plan, exported signature, reports and documentation.
Prefix private generator names so they cannot become keywords. Additional
protected operation names go in `Catalogue.reserved`. The normalized schema
ID is protected separately. Primitive words occupy the type namespace only.

### Shapes, validation and source identity

`flat-v1` models the original flat profile. Its unsigned fields use `u32`
or a closed `bounded32` interval. Boolean fields are allowed on output.
`general-v1` also supports boolean input, strings, signed integers, u64,
enum membership, optional fields, lists and nested records. Limits come
from [the general profile](../tests/general/README.md). A decoded string
value or enum label has at most 256 UTF-8 bytes. Object names are field
identifiers, matched exactly after decoding. Their encoded bytes count
toward the 1,024-byte body limit. Lists have at most 64 items or their lower declared
limit. Containers contribute to a depth limit of 8. Named wrappers and
optional presence add no container. Absent optional fields use `none`.
JSON null has no value constructor.

`Value` and `Request` compute the typed field structure directly from the
signature. Use `ℕ` for unsigned values and the canonical `Signed` sum for
signed values. A concrete `IntegerConversion` must use the protected
`RattleIntegers.Integer.ℤ` constructors from
`rattle/logic/semantics/integers/src/Integer.antt`, lines 17–19.
Prove `encode (pos n) ≡ inl n`, `encode (negsuc n) ≡ inr n` and restoration
of every source integer. `inr n` means negative `n + 1` in magnitude.
An arbitrary permutation that round-trips fails the constructor equations.

`ScalarFits`, `Conforms` and `Typed` are propositions over mathematical
values. `scalar-exact`, `value-exact` and `request-exact` prove both
directions of the executable mathematical tests. These cover numeric
bounds, byte length, byte range, exact enum membership, optional presence,
list lengths, all list elements and all nested fields. UTF-8 validity,
numeric token grammar, duplicates, unknown fields, missing keys and
explicit null must remain covered at the parsing boundary.

Protect `InputSpec.project` as an independent map of the original typed
candidate and ordered captures into the designated request. Preserve every
path, query and body source separately, including error flags. Use `none`
when the request cannot be formed. Preserve malformed and out-of-range
cases in the candidate domain. Do not truncate, wrap, silently substitute
or prefilter them. `permits` gives the independent extra conditions.
`bounds` proves that every permitted projection is typed. For a validator
`v`, `CorrectValidator` requires exactly the projected, permitted request
in both directions, for every candidate, capture list and proposed request.

Projects can use `schema-inputs`, `schema-validator` and `schema-exact`
to discharge the structural part and supply a proof for each extra
predicate. `Extracts` independently specifies capture order and source
values. `SafeSelection.forwards` handles any such capture witness. The
projection and extra predicate must connect each typed slot to its source.
The register example proves exact capture spelling and rejects inconsistent
typed values via `reg-source`. In a concrete project, compare the emitted
projection and all direct call arguments to the approved field map.

## Local semantics and evidence

The project supplies an independent `Specification`, including the initial
state, invariant, input requirements, outcome relation and response
projection. A handler receives `View` of the state and a typed request.
The stateless and technical views contain only `Unit`. A successful
transition proposes a successor. Every other access mode has a unit
proposal, and a refusal has no successor slot.

For each enabled key, discharge the three fields of `Local`.

| Field | Obligation |
| --- | --- |
| `realizes` | On every invariant starting state and admitted request, the actual handler satisfies its independent contract. |
| `typed-reply` | A contract result renders as the declared success type or one of its exact error/status pairs. |
| `safe-write` | Every successful local transition allowed by the contract proposes a state satisfying the invariant. |

`Observation` records the reply, list of domain calls with typed requests,
and list of committed successors. `Returned` specifies these independently
of `finish`. Writes contribute exactly one commit even when the value
stays equal. Reads and refusals contribute none. `Step` describes routing
and the selected contract without assuming the final invariant.
`non-post` proves that every non-POST command has zero commits from the
well-formed declaration alone.

In the executable, connect the actual post-call state to the observation.
A fabricated event record cannot establish how many calls were made.
The controller must independently check the generated control flow, call
edges, exact arguments, return use and commit sites. A runtime model with
hidden mutable state would also need a proof accounting for those effects.
Keep the typed transition boundary explicit and confine the socket loop
to passing and replacing the proved state.

## Binding a program

1. Mount the exact shared file as `specs/Generality.antt`. In
   `specs/Lib.antt`, declare `pub mod Generality`. Use the full path
   `Rattle.CRATE.specs.Generality` in the same crate's other AnTT files.
   To expose a namespace in clauses, use the explicit alias
   `pub use Rattle.CRATE.specs.Generality as generality` in the library
   root, or expose project wrappers. Substitute the actual crate name.
   Avoid a wildcard import into the generated prelude.
2. Read the protected declaration, per-key formulas, type and contract
   references and project policy independently of the generated plan.
   Supply separate concrete `Binding` rows from the emitted dispatch
   layout. The controller checks that these match the executable call
   sites. The proof checks each `Binds` field, including the target key,
   original ID, method, template and full exported signature. End the
   `Aligned` chain only when both lists end.
3. Generate one closed `Revision` with declaration, local witnesses,
   actual plan and bindings. Apply `checked-revision` or `instantiate`.
   The closed proof must depend on the shared exports. Keep the instance,
   project specifications, adapters, witnesses, proof imports and clause
   bindings protected. Check that the proof refers to the same operation
   keys, project types and direct calls used in the executable.
4. On the typed Rattle boundary, use total validators and handlers with
   exact input projections and result clauses. Prove the selected action,
   the unchanged request supplied to the actual handler, and the
   corresponding returned result and updated state for every branch.
   Pass the exact command and state into `instance.selection` and
   `instance.composition.refines-step`. Prove the concrete result and
   effect equal the mathematical result. Use that equality to transport
   `Step` to the actual result, then apply `preserves-step`. Include
   initialization, rejection and the loop's state handoff. Require the
   matching handler contracts at the executable calls. Retain all
   project-specific guarantees independently.
5. Inspect full program proof inputs, executed actions, obligations,
   verdict, publication and running ELF. A check of a mathematical
   module cannot establish this link. Verify the trusted generator,
   parsing boundary and evidence handling against the protected policy.
   Report these assumptions in both report views. HTTP bytes, parsing,
   serialization and the exact schema download remain tested.

The pin's `rattle/docs/REFERENCE.md`, lines 163–180, documents namespace
visibility and the clause prelude. The loader rejects inline named
modules in `rattle/compiler/antt-facade/src/check/in_place.rs`, lines
16–24 and 66–91. This file uses anonymous sections only. It imports
`Prim.Native.Nat`, `native` and `std`. The checked logic closure in
`rattle/bazel/BUILD.bazel`, lines 36–43, 60–62 and 95–104, includes these
libraries. `rattle/bazel/proofs.bzl`, lines 177–191, 247–256 and 287–302,
defines how specification, proof and verdict inputs enter the build.

## Extensions and frozen identity

For a new key in the same application universe, split the previous list at
the insertion position. Supply `Admissible` for the new row and `Same` for
old validator and handler behavior, plus the new local proofs and aligned
plans. `retain-all` also handles arbitrary finite enlargement and reordering
under inclusion of the old keys. The state, specification and invariant
are fixed throughout this part.

For a separately typed predecessor, keep the actual frozen declaration
and typed mappings available. Compare their hashes to the approved
baseline outside the candidate tree. Use `historical` with these inputs.

* `prior` is the frozen `Revision`. `base` is the union revision with
  only the previous keys enabled. The union may contain new types,
  clauses, keys, command representations and result representations.
* `Embedding` uses the same state type, injections for keys, candidates
  and per-key results, and exact old header equalities. Use `refl` for
  the protected state and unchanged headers. `lift-request` derives
  each field translation from the header equality.
* `Agreement` preserves version, declared type rows, contract names,
  reserved names, ordered public keys, declarations, initial state and
  invariant. It also checks local project transformations for projection,
  permissions, formulas in both directions, renderings and handler offers.
  Supply a direct proof against the frozen project for every enabled key.
* `lift-plan` derives the relationship between concrete plans.
  `lift-validation` uses both revisions' validator proofs and the
  projection and permission correspondence, including absence.
  `lift-dispatch` transports calls and commits. `lift-run` handles every
  previous history on the restriction. `historical` combines these with
  the actual U04 extension. `unchanged-history` covers sequences of
  prior matches and disjoint misses after enlargement. `Historical.methods`,
  `added` and `unavailable` describe changed availability separately.

For several fresh routes, iterate the insertion theorem with the
corresponding intermediate enabled lists. Protect historical sources
and mapping identities separately. A common catalogue reconstructed
only from new code does not establish historical identity.

## Development checks

With the project's local isolated AnTT harness and the pinned upstream
checkout, run these from the repository root.

```sh
toolchain/dev-antt.sh framework/specs/Generality.antt -j 1 --no-cache
toolchain/dev-antt.sh framework/specs/Generality.antt type U01
toolchain/dev-antt.sh framework/specs/Generality.antt type U02
toolchain/dev-antt.sh framework/specs/Generality.antt type U03
toolchain/dev-antt.sh framework/specs/Generality.antt type U04
toolchain/dev-antt.sh framework/specs/Generality.antt type historical
```

The file includes closed proof clients. `bool-empty`, `bool-singleton`
and `bool-extension` use Boolean state. The register uses natural state,
a numeric candidate with an optional flag, and key-specific natural or
Boolean results. `reg-reachable` and `reg-source` quantify over admitted
values and contradictory spellings. `reg-history` includes validation
failure, refusal, success and a read. `reg-upgrade` proves compatibility
with a separately typed predecessor. `boundary-conforms` and
`boundary-overflow` exercise mixed nested fields.

Use independent failing controls for each generated program. Remove
the shared dependency, omit a route, substitute a target, alter a
validated value and attempt an unauthorized write in separate copies.
Check the precise policy or proof obligation and record the actual
diagnostic and witness. Check historical drift separately. Recheck the
unchanged copy. Development probes cannot replace those application
controls or the release's business mutation suite.
