# Proven SDK user guide

Use the `general-v1` profile to describe HTTP operations, implement typed functions in Rattle, and prove their contracts in AnTT. The SDK generates the server, dispatch and OpenAPI document from the same declaration. The contract still needs a human decision about what the application should do.

This guide starts with the installed Hello service and adds two endpoints to it. It then builds a separate audio panel example with a successful state change, a business refusal and a malformed request. The **project source** blocks in that example form one complete source set. Keep this guide outside the application tree.

## Run Hello

Use a verified SDK installation with `proven` on your path. Any Linux machine with an x86-64-v3 processor and AVX2 will do. Work as an unprivileged user with a private writable home. The commands need no network, and every service listens only on `127.0.0.1`. Other users and programs of the same machine can still reach that address, so use synthetic data. Leave the SDK, checker, compiler and trusted cache unchanged. No model connection or developer toolchain is required.

In a writable parent directory, choose a name that does not exist.

```sh
proven --help
proven new sound-lab
cd sound-lab
proven describe --json
proven contracts --operation hello --json
proven check --json
proven dev
```

`new` copies the reviewed starter. The directory can be called `sound-lab` while the Rattle crate remains `hello`. `dev` first compiles the source and runs it as an [unverified preview](DEVELOPMENT.md#run-and-reload), which no proof covers. Behind it the full proof runs, or the SDK confirms the matching published executable. The checked executable then takes over the same address, and the `STARTING` event names it. In another terminal, try these requests.

```sh
curl --noproxy '*' -i http://127.0.0.1:8080/hello
curl --noproxy '*' -i http://127.0.0.1:8080/openapi.json
```

Expect HTTP 200 and `{"message":"Hello, world!"}` for the first request. The second returns the OpenAPI 3.1 document. Its `paths` describes the public operation. The technical schema endpoint itself stays out of that list. Stop the foreground server with Ctrl-C before running a second process on the same address.

```sh
proven openapi --check --json
proven build --json
```

`openapi --check` compares canonical bytes with the reviewed reference. Plain `openapi` exports the generated document. `build` verifies the full program and reports the executable's project-relative `elf` path and `sha256`. To launch that file yourself, first check its identity. Paste the path and digest from the same successful response on separate lines.

```sh
read -r executable
read -r digest
printf '%s  %s\n' "$digest" "$executable" | sha256sum --check - && "$executable"
```

The standalone ELF also serves loopback. Restarting starts a new process with the declared initial state. Stop it before running HTTP tests. The examples below assume the application is your current directory. Alternatively use `--app PATH` on a project command. For `new`, this flag selects the parent directory.

## Add your own endpoint

`proven dev` runs any API that you declare, as an unverified preview. That program has all your rights and no sandbox, like any program that you compile yourself. Keep `proven dev` running in the Hello project and replace these files. The example adds `GET /health` with a fixed answer and `POST /add` with code of its own.

**Your file** · `api.toml`

```toml
format = 2
title = "Hello World"
version = "1.0.0"
wire = "general-v1"
openapi = "/openapi.json"

[model]
Greeting = { message = "string" }
Health = { status = "string" }
Terms = { left = "i32", right = "i32" }
Sum = { sum = "i64" }

[route.hello]
get = "/hello"
ok = "Greeting"
access = "none"

[route.health]
get = "/health"
ok = "Health"
access = "none"

[route.add]
post = "/add"
body = "Terms"
ok = "Sum"
access = "none"
```

**Your file** · `policy/catalogue.json`

```json
{
  "format": 2,
  "wire": "general-v1",
  "profile": "general-v1",
  "crateName": "hello",
  "contracts": {},
  "properties": {
    "hello": ["ExactResponse"],
    "health": ["ExactResponse"],
    "add": ["ExactSum"],
    "openapi": []
  },
  "reserved": ["main","initial","dispatch","validate","render","prepare","serve"]
}
```

**Your file** · `policy/bindings.json`

```json
{
  "invariant": "ValidState",
  "operations": {
    "hello": {
      "kind":"constant",
      "value":{"message":"Hello, world!"},
      "tests":["response","quickstart"],
      "assumptions":["A02","A03","A04","A05","A06"]
    },
    "health": {
      "kind":"constant",
      "value":{"status":"up"},
      "tests":["response"],
      "assumptions":["A02","A03","A04","A05","A06"]
    },
    "add": {
      "kind":"handler",
      "decision":"Addition",
      "success":"Added",
      "clauses":[
        {"id":"sum","predicate":"AddsBoth","args":["a","result"],"properties":["ExactSum"]}
      ],
      "tests":["response"],
      "assumptions":["A02","A03","A04","A05","A06"]
    },
    "openapi": {
      "kind":"schema",
      "tests":["quickstart"],
      "assumptions":["A02","A03","A04","A05","A06"]
    }
  },
  "evidenceOrder":[]
}
```

**Your file** · `bodies/add.rt`

```rattle
{
    let left = a.r.left as i64;
    let right = a.r.right as i64;
    Addition::Added(Sum { sum: left + right })
}
```

Every save shows the project as it is at that moment. While the files do not fit together yet, the event is `PREVIEW_FAILED` with the reason and the place. Once they do, the new endpoints answer.

```sh
curl --noproxy '*' http://127.0.0.1:8080/health
curl --noproxy '*' -H 'Content-Type: application/json' \
  --data '{"left":2,"right":40}' http://127.0.0.1:8080/add
```

Expect `{"status":"up"}` and `{"sum":42}`. The new routes are in `/openapi.json` too.

**No proof covers your endpoints yet.** The installed SDK carries a review for Hello only, so the preview is followed by the event `UNREVIEWED` and no proof runs. `build`, `prove`, `test` and `check` refuse this source with exit 3. They need a reviewed contract and an operator's grant for your project, as described in [preparing a project grant](../operator/README.md). The clause `AddsBoth` and the property `ExactSum` name what you intend to prove. A preview needs only their names. It also works before the files under `specs/`, `proofs/` and `tests/` exist.

Delete `bodies/add.rt`, put the three original files back, and `dev` proves Hello again.

## Before editing

Run `proven describe --json` to see the reviewed paths, operations, writable scope and available capabilities. Use `proven contracts --json` to inspect the registered formulas, dependencies and assumptions. A path listed as writable still has to satisfy the active review and the checks on its contents.

- **Existing application.** Work only inside the granted scope. This can include handler bodies, ordinary proofs and permitted extra tests. Keep the approved models, specifications, imports, initial state, bindings, clauses, test expectations and build machinery fixed. Never edit generated output.
- **New declaration or changed semantics.** Prepare a separate proposal. Write down the admissible inputs, initial facts, success and refusal conditions, state effects, unchanged fields and concrete boundary cases. Obtain the applicable domain and verification reviews. A trusted operator binds a permitted snapshot or edit policy to the SDK and independent reference checks. Local policy files describe the project. They are enough for an unverified preview in `proven dev`. They cannot authorize a proof, a publication or a strict result.
- **Diagnostic access.** An operator can grant a reviewed draft access to `describe`, `contracts`, `check`, `openapi` without `--check`, `goals` and `explain`. Publication, execution and acceptance require their own authorization. If a valid proposal is refused for lack of authority, retain the refusal for the operator. Do not copy permissions or edit the installed starter.

When a requirement conflicts with an example or needs an extra premise, record the exact obligation, a minimal conflicting input and state, and the impact. Stop that change for separate domain-owner and verification review. Never restrict the admitted inputs, relax a guarantee, add an axiom or change a protected expectation to close a goal.

## How a project fits together

All paths below are relative to the application root. The public declaration and policy inputs are closed formats. Use UTF-8 and unique keys. Keep only the files authorized for this project, including any supplied documentation. Keep unrelated notes and build scratch elsewhere.

| Input | Meaning |
| --- | --- |
| `api.toml` | Service metadata, types, routes, access, public errors and contract names |
| `policy/catalogue.json` | Profile, crate name, contract access modes, property IDs and reserved names |
| `policy/bindings.json` | Invariant, operation kinds, typed decisions, clauses, tests, assumptions and evidence order |
| `policy/documentation.json` | Model examples and optional parameter examples for OpenAPI |
| `policy/unit.json` | Native test target and fully qualified test names |
| `state/TYPE.rt` | State struct and total `initial()`, also used for stateless services |
| `bodies/OP.rt` | One block for each handler. The generator supplies the signature and contract |
| `specs/Contract.antt` | Logical seed, invariant, domain definitions and clause predicates |
| `specs/Preservation.antt` | Preservation lemmas when any operation can change state |
| `specs/Witnesses.antt` | Checked examples of valid inputs, decisions and initialization |
| `specs/Models.antt` | Reference semantics and supporting theorems when handlers are present |
| `proofs/Lib.antt` | Ordinary proofs for generated obligations, including the link to the examples |
| `tests/caller.rt` | Rattle unit tests compiled into the generated test module |

`TYPE` and `OP` mean the exact declared type name and operation ID. A reviewed `specs/Imports.antt` can add dependencies to the generated specification. The other specification files are fragments of one module. The ordinary proof file has its own module header. The SDK owns the runtime, selector, validation, generated Rattle and AnTT, request loop, source maps and build rules.

### Reading Hello

Here is the shipped `api.toml`.

```toml
format = 2
title = "Hello World"
version = "1.0.0"
wire = "general-v1"
openapi = "/openapi.json"

[model]
Greeting = { message = "string" }

[route.hello]
get = "/hello"
ok = "Greeting"
access = "none"
```

`policy/bindings.json` supplies the exact response.

```json
{
  "invariant": "ValidState",
  "operations": {
    "hello": {
      "kind":"constant",
      "value":{"message":"Hello, world!"},
      "tests":["response","quickstart"],
      "assumptions":["A02","A03","A04","A05","A06"]
    },
    "openapi": {
      "kind":"schema",
      "tests":["quickstart"],
      "assumptions":["A02","A03","A04","A05","A06"]
    }
  },
  "evidenceOrder":[]
}
```

A `constant` is an input-free, state-free operation with a typed literal and no business errors. The response has to satisfy its entire model. A documented example for that model must agree with the constant. The generated function takes no arguments and returns the model directly. For example, the starter test calls `hello().message.as_str()`. There is no `bodies/hello.rt`. The `schema` binding is reserved for the technical operation.

Omitting `state` selects `EmptyState`. The starter still supplies `state/EmptyState.rt`, a logical seed and invariant, witnesses, an ordinary proof and a registered unit test. The constant and schema need no handler model or preservation file.

## Declaration reference

The format below is defined by the SDK manifest validator, typed generator and `general-v1` wire profile.

### Names, shapes and routes

- The root keys are `format = 2`, nonempty `title` and `version` strings, `wire = "general-v1"`, the fixed schema path `openapi`, and an optional `state` type name. Use `"/openapi.json"` for the standard technical route. State is private to the application and distinct from public wire types.
- Use ASCII identifiers starting with a letter, followed by letters, digits or underscores. Avoid language keywords and generated or reserved symbols. Names in a common namespace must stay distinct after removing underscores and folding ASCII case. Keep operation, type, constructor, contract and property names unambiguous. Choose a simple crate identifier other than `core`, `std` or `runtime`.
- In general-v1, a JSON object name must match its declared field identifier exactly after decoding escapes. Two spellings of the same name count as a duplicate. The 256-byte limit per string in the wire description applies to values and enum labels. The entire encoded request body, including names and escapes, must fit in 1,024 bytes.
- Declare named types in `[scalar]`, `[enum]` and `[model]`. Every model is a closed object. Its named fields define the full key set. Required fields must be present. Omit an optional field to express absence. An empty object, an empty collection and absence are distinct.
- A `[route.OP]` table has exactly one `get` or `post` path, an `ok` model and `access`. It can have `path`, `query`, `body`, `errors` and `contract`. `body` names a model and requires POST. `errors` maps each business error identifier to an HTTP status from 400 through 599. The success status is 200.
- Use `/` or an absolute path of nonempty segments. A literal uses visible ASCII except `/ ? # % { }`. A capture occupies an entire segment, for example `/channels/{channel}`. Give each capture exactly one scalar type in `path`. Query values are scalar and may be optional. Keep names distinct across both tables. Reserve `r` for the body and `s` for state.
- Routes are compared structurally. A capture can overlap a literal even if the types would reject that literal. Overlapping templates are disallowed unless the methods differ and both the template and path declarations match exactly. Include the technical endpoint in this check.

| Shape in TOML | Rattle value | Constraint |
| --- | --- | --- |
| `"bool"` | `bool` | `true` or `false` |
| `"u32"`, `"u64"`, `"i32"`, `"i64"` | Corresponding fixed-width integer | In range with canonical decimal spelling |
| `"string"` | `String` | At most 256 decoded UTF-8 bytes |
| Named scalar such as `"Level"` | `u32` | Declare `Level = { base = "u32", min = 0, max = 12 }` in `[scalar]`. Bounds are inclusive |
| Named enum such as `"Band"` | `Band` | Declare `Band = ["low", "high"]` in `[enum]`. Distinct strings, at least one, up to 256 decoded bytes each. Generated variants are `Band::Band_0`, `Band::Band_1` in declaration order |
| A model name | Generated record | Nested records use the same closed-object rules |
| `{ list = "Level", max = 6 }` | `Vec<u32>` | Ordered, length at most `max`. The bound must be from 0 through 64 |
| `{ optional = "Level" }` | `Option<u32>` | Only the enclosing field may be optional. An optional list is written `{ optional = { list = "Level", max = 6 } }` |

Keep schemas acyclic and within eight nested containers. Lists can contain other bounded lists and records. An element cannot be optional. A record inside a list can have optional fields.

For a route with a capture and an optional query parameter, these keys go in the route table. This syntax example uses the `Level` and `Band` declarations above. Keep it separate from the complete project below.

```toml
post = "/channels/{channel}/sound"
path = { channel = "Level" }
query = { tone = { optional = "Band" } }
```

For `/channels/3/sound?tone=high`, the generated record contains `channel: u32` and `tone: Option<Band>` with values `3` and `Some(Band::Band_1)`. Omitting `tone` gives `None`. A declared body adds a separate `r` field.

The root path `/` has zero segments. Other routes use nonempty segments. For a typed dispatch test, the captured value in the input record must agree with the corresponding path bytes. A record with `channel = 3` cannot be used with the segment `4`, even though both values fit the scalar range. Signed decimal zero has one permitted spelling, `0`.

### What reaches the handler

| Access | Signature pattern for operation `OP` | Result and effect |
| --- | --- | --- |
| `none` | `fn OP(a: &Args_OP) -> Decision` | Stateless computation |
| `read` | `fn OP(s: State, a: &Args_OP) -> Decision` | Reads the current state and leaves it unchanged |
| `transition` | `fn OP(s: State, a: &Args_OP) -> Outcome` | POST only. Proposes a decision and a next state |

These are handler signatures. Substitute the binding's actual type names. Every handler receives an argument record, even if it is empty. Path and query fields live directly on `a`. A declared body lives at `a.r`. For example, a scalar capture named `channel` is read as `a.channel`. `read` and `transition` require a declared state and a named contract registered for that access mode. If an operation with `none` names a contract, its registered access must also match.

A handler's decision is an enum. The success constructor carries the `ok` record. Each business error has a distinct constructor without a payload. A transition also has a named outcome record with `decision` and `next` fields. Even a rejected transition must propose the **entire original state**. For a successful change, explicitly constrain all state fields that must remain unchanged.

### HTTP and JSON behavior

The shipped runtime handles one HTTP/1.1 request per connection. It uses exact, case-sensitive paths. Use a Host header, CRLF framing and a decimal Content-Length for POST. Send `Content-Type: application/json` and a JSON object. If a POST declares no body model, send `{}`. A zero-byte payload is malformed JSON. Keep GET body-free. Use ordinary `name=value` query pairs separated by `&`. Percent escaping is unsupported, and `+` is not decoded as a space.

The runtime limits the header section including the request line and final separator to 8192 bytes and the body to 1024 bytes. Use exact lower-case booleans. Integer fields accept decimal digits with an optional minus for negative signed values. Avoid leading zeroes, a plus sign, negative zero, fractions, exponents and quoted numbers. A malformed number such as a JSON token with a redundant leading zero fails syntax checking. A well-formed fraction fails the integer profile.

| Example failure | HTTP response |
| --- | --- |
| Broken framing or duplicate Content-Length | 400 `bad_request` |
| Header section too large | 431 `headers_too_large` |
| Missing POST length or excessive body length | 411 `length_required` or 413 `body_too_large` |
| Unknown path or unsupported method on a known path | 404 `route_not_found` or 405 `method_not_allowed` with `Allow` |
| Unsupported POST media type | 415 `unsupported_media_type` |
| Malformed JSON or invalid UTF-8 | 400 `invalid_json_profile` |
| Unknown or duplicate decoded keys, missing required field, explicit `null`, wrong type, out-of-range value, invalid capture or repeated query key | 422 `invalid_input` |

These are single-fault examples. Framing, selection, JSON parsing and typed checks occur before a domain decision. The error body has the form `{"error":"invalid_input"}` with the applicable code. A declared business refusal comes from a valid call, even if its status happens to match a protocol error. Test the body, the call path and the resulting state as well as the status.

The generated document records these details under `x-proven-wire-profile`, including separate five-second receive and send deadlines. A timeout or premature EOF can close the connection without a response. Ordinary schema validation cannot check every byte-level constraint. In particular, count decoded UTF-8 bytes for the string limit.

## Worked example — an audio panel

Prepare this as an independent **new project proposal**. Keep the previous Hello directory intact. Use a clean project directory with the following source files and any unchanged guidance required by your operator. This example replaces the starter application as a whole. `proven dev` runs it as an unverified preview right away. A proof, a published executable and the checks need its own review and grant.

The panel has a quiet-mode switch and an indicator lamp. Both start off and must agree. Changing the switch sets the lamp to the same value and returns the new lamp value. Asking for the current setting returns a business refusal and leaves both bits unchanged. The valid input domain includes both booleans in either valid state.

| Prior switch and lamp | JSON body | Expected decision | Next switch and lamp |
| --- | --- | --- | --- |
| Both off | `{"quiet":true}` | 200 `{"lamp":true}` | Both on |
| Both on | `{"quiet":true}` | 409 `{"error":"same_setting"}` | Both on |
| Both on | `{"quiet":"false"}` | 422 `{"error":"invalid_input"}` before the handler | Both on |
| Both on | `{"quiet":false}` | 200 `{"lamp":false}` | Both off |
| Both off | `{"quiet":false}` | 409 `{"error":"same_setting"}` | Both off |

### Declare the endpoint and bind its claims

**Project source** · `api.toml`

```toml
format = 2
title = "Audio panel"
version = "1.0.0"
wire = "general-v1"
openapi = "/openapi.json"
state = "Audio"

[model]
Preference = { quiet = "bool" }
Indicator = { lamp = "bool" }

[route.tune]
post = "/sound"
body = "Preference"
ok = "Indicator"
errors = { same_setting = 409 }
access = "transition"
contract = "SetQuiet"
```

`SetQuiet` is the named contract in the catalogue. `SetExactly` is the property to establish. Neither identifier is an implementation. The catalogue registers the access mode, claim IDs per operation and crate used in generated imports and test names. Register the technical endpoint even though it has no business property.

**Project source** · `policy/catalogue.json`

```json
{
  "format": 2,
  "wire": "general-v1",
  "profile": "general-v1",
  "crateName": "panel",
  "contracts": {"SetQuiet": "transition"},
  "properties": {"tune": ["SetExactly"], "openapi": []},
  "reserved": ["main", "initial", "dispatch", "validate", "render", "prepare", "serve"]
}
```

**Project source** · `policy/bindings.json`

```json
{
  "invariant": "ValidState",
  "operations": {
    "tune": {
      "kind": "handler",
      "decision": "Setting",
      "success": "Applied",
      "errors": {"same_setting": "Kept"},
      "outcome": "Change",
      "clauses": [
        {"id": "set_quiet", "predicate": "Sets", "args": ["s", "a", "result"],
         "properties": ["SetExactly"]}
      ],
      "tests": ["response", "quickstart"],
      "assumptions": ["A01", "A02", "A03", "A04", "A05", "A06"]
    },
    "openapi": {
      "kind": "schema",
      "tests": ["quickstart"],
      "assumptions": ["A02", "A03", "A04", "A05", "A06"]
    }
  },
  "evidenceOrder": ["tune"]
}
```

Follow the names through this binding.

1. `tune` selects `bodies/tune.rt` and gets a generated `Args_tune` holding the typed body. `Setting` is a generated decision enum with `Applied(Indicator)` and `Kept`. `Change` is the generated result record with `decision: Setting` and `next: Audio`.
2. The generator inserts the named postcondition `ensures set_quiet { specs.Sets s a.now result }`. In a Rattle contract, `a.now` denotes the current logical value of the borrowed argument. In the Rattle function body, use `a` directly. In the AnTT predicate, the argument is already a value.
3. For each clause, give a distinct `id`, a predicate name, the predicate's arguments **in order**, and the property IDs it supports. The available argument names are `a`, `result`, and `s` for operations with state access. The generator constructs `Rule_OP` from the ordinary clause predicates in declaration order. A singleton is the predicate itself. Multiple predicates form a product. A clause marked `"consequence":true` is an additional postcondition excluded from this product. Keep at least one ordinary clause.
4. Include every handler in `evidenceOrder` once. `tests` and `assumptions` reference the independently maintained test and assumption registers. In this example `response` is the native test and `quickstart` is the external HTTP group. The assumption IDs cover intent, the verification toolchain, build integrity, host, framework and integration. Listing an ID supplies neither a test result nor a proof.

**Project source** · `policy/documentation.json`

```json
{"examples":{"Preference":{"quiet":true},"Indicator":{"lamp":true}}}
```

Use `examples` keyed by model name and, when needed, `parameters` keyed first by operation ID and then by parameter name. Supply legal values. The exported operation records its property IDs as `x-proven-contract-ids`. The external reference and acceptance cases are reviewed separately.

### Write the state and initial safety contract

**Project source** · `state/Audio.rt`

```rattle
#[derive(Clone, Copy)]
pub struct Audio {
    pub quiet: bool,
    pub lamp: bool,
}

#[total]
pub fn initial() -> Audio
    ensures valid { specs.ValidState result }
    ensures seed { result ≡ specs.Seed }
    ensures examples { specs.Coverage }
{
    Audio { quiet: false, lamp: false }
}
```

`#[total]` asks the verifier to establish a total function. Each named `ensures` is a separate obligation. `result` is the returned value. The generated initialization proof consumes the clause named `valid` for the invariant registered in the bindings. Keep the spelling and prove it for the **actual** initial value. The `seed` clause identifies exactly which safe state the server starts in. The `examples` clause links checked witnesses into verification. A mathematical seed satisfying an invariant by itself would leave the executable initializer unchecked.

Here state has copy semantics. Public request and reply records are generated separately and can own data. Keep the state independent of sockets, files, clocks, secrets and hidden mutable storage. Initialization takes no external input.

### Specify all decisions in AnTT

**Project source** · `specs/Contract.antt`

```antt
abbrev pub Seed : Audio
Seed = record { quiet = false; lamp = false }

abbrev pub ValidState : Audio → Type 0
ValidState s = s.lamp ≡ s.quiet

abbrev pub keep : Audio → Change
keep s = record { decision = Kept; next = s }

abbrev pub apply_mode : Bool → Change
apply_mode b = record {
  decision = Applied record { lamp = b };
  next = record { quiet = b; lamp = b };
}

abbrev pub plan : Bool → Bool → Audio → Change
plan false false s = keep s
plan false true  s = apply_mode true
plan true  false s = apply_mode false
plan true  true  s = keep s

abbrev pub Sets : Audio → Args_tune → Change → Type 0
Sets s a o = o ≡ plan s.quiet a.r.quiet s
```

Read the type before the equations. `Audio → Args_tune → Change → Type 0` takes three values and returns a proposition represented as a type. `abbrev pub` gives a public definition that can reduce transparently. An equation begins with the defined name and patterns for its arguments. The four `plan` equations cover every pair of boolean settings. The specification makes even the unused fields of a refusal observable by requiring equality of the whole result.

The generated module already imports the application types and their constructors. In AnTT, write `Kept`, `Applied v`, `record { field = value }` and `x.field`. Rattle uses qualified variants and `Type { field: value }`. The two languages express the same data but have different syntax.

### Implement only the Rattle block

**Project source** · `bodies/tune.rt`

```rattle
{
    let b = a.r.quiet;
    if b == s.quiet {
        return Change { decision: Setting::Kept, next: s };
    }
    Change {
        decision: Setting::Applied(Indicator { lamp: b }),
        next: Audio { quiet: b, lamp: b },
    }
}
```

The SDK wraps this block with `pub fn tune(s: Audio, a: &Args_tune) -> Change`, the totality annotation, state and argument validity requirements, and the postcondition. The type checker handles the ownership of each value. Read through the borrow without moving an owned field out of it. Local `let`, `if`, `match`, explicit `return` and a final expression are useful here. A final expression yields the result without a trailing semicolon.

Use exactly one outer block. Keep signatures, imports, declarations, nested functions, closures, loops, macros, IO, unsafe operations and contract syntax out of this file. Avoid shadowing generated names, arguments, operations and reserved symbols. Arithmetic on machine integers needs bounds for intermediate operations as well as the final result. Give the verifier the true domain and a reason every evaluated expression is safe.

### Preserve safety for every permitted step

**Project source** · `specs/Preservation.antt`

```antt
pub preserves_tune : (s : Audio) (a : Args_tune) (o : Change)
    → ValidState s → ValidArgs_tune a → Rule_tune s a o → ValidState o.next
preserves_tune s a o safe valid rule = grind_qf
```

Parenthesized binders give names to values used later in the type. The proof takes the state, typed argument and outcome, then evidence of a valid starting state, valid arguments and the full operation rule. It must establish validity of the proposed state on **every** branch. The `grind_qf` tactic closes this finite equality problem. It is checked against the given type.

For each transition `OP`, provide `preserves_OP` with that parameter order. The generator derives the dispatcher step theorem and an induction over a list of typed commands and transitions. The empty history uses equality with the initial state. Each further step uses preservation for the selected operation. Reads and pre-call rejections keep the original state. This proves an invariant of the specified typed histories. Separate tests check that the running process follows those histories over TCP.

### Give checked witnesses

**Project source** · `specs/Witnesses.antt`

```antt
abbrev pub request : Bool → Args_tune
request b = record { r = record { quiet = b } }

abbrev pub Coverage : Type 0
Coverage = ValidState Seed
    × ValidArgs_tune (request true)
    × Rule_tune Seed (request true) (apply_mode true)
    × ValidArgs_tune (request false)
    × Rule_tune Seed (request false) (keep Seed)

pub witnesses : Coverage
witnesses = (refl,
    (G.request-exact g7-app D.key_tune (g7-pack-tune (request true))).0 refl, refl,
    (G.request-exact g7-app D.key_tune (g7-pack-tune (request false))).0 refl, refl)
```

`Coverage` is a product of obligations. The tuple has evidence for each factor in the same order. `refl` proves equality when both sides reduce to the same term. A concrete `ValidArgs_tune` proof uses the forward direction `.0` of the generated request-test equivalence, applied to `refl` because the test reduces to true. If a concrete request is outside the domain, that step fails.

The aliases `G` and `D` denote the shared specification and generated declaration. `g7-app`, `D.key_tune` and `g7-pack-tune` identify this application, operation and argument encoding. `ValidArgs_OP a` checks the packed path, query and body. A business refusal still needs an admitted input and evidence of the claimed decision. A malformed wire request belongs in the negative HTTP tests.

Provide checked initialization, at least one meaningful witness for each decision, and boundary and state-transition examples appropriate to the specification. Tie witnesses to concrete expected outputs or next states. Witnesses rule out some vacuous or inconsistent specifications. The universal proof still has to cover inputs beyond those examples.

### Connect a valid model to the actual handler

**Project source** · `specs/Models.antt`

```antt
abbrev pub model_tune : Audio → Args_tune → Change
model_tune s a = plan s.quiet a.r.quiet s

pub model_rule_tune : (s : Audio) (a : Args_tune)
    → ValidState s → ValidArgs_tune a → Rule_tune s a (model_tune s a)
model_rule_tune s a safe valid = refl

pub model_unique_tune : (s : Audio) (a : Args_tune) (o : Change)
    → ValidState s → ValidArgs_tune a → Rule_tune s a o → o ≡ model_tune s a
model_unique_tune s a o safe valid rule = rule

pub typed_setting : (d : Setting) → Reply_tune d
typed_setting (Applied v) = (tt, tt)
typed_setting Kept = tt

pub model_reply_tune : (s : Audio) (a : Args_tune) (o : Change)
    → ValidState s → ValidArgs_tune a → Rule_tune s a o → Reply_tune o.decision
model_reply_tune s a o safe valid rule = typed_setting o.decision

pub model_refusal_tune : (s : Audio) (a : Args_tune) (o : Change)
    → ValidState s → ValidArgs_tune a → Rule_tune s a o
    → Unchanged_tune s o.next o.decision
model_refusal_tune s a o safe valid rule = grind_qf
```

These definitions are consumed by the generated proof. A reference function alone cannot certify the executable. The handler must establish its actual clauses, and the proof must relate any result satisfying those clauses to the model.

For each handler substitute its ID for `OP` and its result type for `R`. Let `a` denote `Args_OP`, and `o` a value of `R`. For a transition, `R` is the outcome. For a read or a stateless handler, it is the decision itself.

| Required name | Arguments in order | Conclusion |
| --- | --- | --- |
| `model_OP` | `s a` | An `R` for the supplied values |
| `model_rule_OP` | `s a safe valid` | `Rule_OP s a (model_OP s a)` |
| `model_unique_OP` | `s a o safe valid rule` | `o ≡ model_OP s a` |
| `model_reply_OP` | `s a o safe valid rule` | `Reply_OP o.decision` for a transition, `Reply_OP o` otherwise |
| `model_refusal_OP` | `s a o safe valid rule` | `Unchanged_OP s o.next o.decision` for a transition only |

Here `safe` proves the invariant of `s`, `valid` proves `ValidArgs_OP a`, and `rule` proves the operation rule for the supplied result. For access `none` omit the state argument and its safety proof throughout, including inside the rule and model applications. For a read retain both. The result equality in the uniqueness theorem has a fixed orientation. An underspecified predicate can admit two distinct results and make this theorem impossible. In that case report the competing results for review.

The generated `Reply_OP` checks a success against its entire declared schema. A business error has no payload to check and reduces to `Unit`. For a transition, `Unchanged_OP` reduces to `Unit` on success and to equality of proposed and original states on refusal. State safety and unchanged state are different claims. A different valid state could still be the wrong result of a refusal.

#### Reading conformance goals

The generated `G.Conforms` predicate walks the logical shape and the packed value together. Some useful reductions follow.

- A record is a product of field checks in sorted field-name order ending in `Unit`. The unique simple witness of `Unit` is `tt`. One boolean field gives `Unit × Unit`, which explains `(tt, tt)` above.
- A bounded scalar requires both inclusive bounds. Other integer types enforce their machine range. In logical expressions unsigned values are naturals. Keep the range proof even if an expression is valid over mathematical naturals.
- A string is a sequence of UTF-8 bytes in the logical model. Its check includes length and byte bounds. Enum labels must belong to the declaration. An absent optional value has no payload to prove. A present one carries the inner check.
- A list needs a length bound and a `G.Each` proof over the elements, also ending in `Unit`. Nested objects and collections apply the same rules recursively.

The generator defines `g7-pack-model-Name` for a model named `Name`. `G.value-exact` relates its executable-style value test to conformance. For the request as a whole, `G.Typed` combines path, query and body. Path fields follow template order. Query fields use sorted name order. Use the generated types to resolve the exact products in a diagnostic.

When a proof term has more components than the expected product, check each component's type. A nested product needs its own tuple. For example, an argument of type `(A × B) × C` takes `((a, b), c)`. To use `refl` in an ordinary proof module, import it there with `from std.Path use refl`. A name imported into the specifications has a different scope.

### Discharge actual verification obligations

**Project source** · `proofs/Lib.antt`

```antt
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where

pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
use Rattle.panel.crate.needs as needs
use Rattle.panel.specs as specs

pub initial-returns-clause-examples {𝓁} : needs.initial-returns-clause-examples-goal {𝓁}
initial-returns-clause-examples known = specs.witnesses
```

Use the crate name from the catalogue in both imports. The module header supplies the target. The default tactic handles routine obligations. Here the explicit theorem named `initial-returns-clause-examples` inhabits the generated `needs` goal with the previously checked witness. The implicit level parameter `{𝓁}` belongs to the goal type. The argument `known` carries facts at this exact program point. Some proofs use only a closed theorem, as here.

Use these steps when writing another ordinary proof.

1. Read the actual goal and context. Follow the generated obligation name and type exactly, including qualifiers, parameters and universe levels. A function can have several obligations for distinct returns, branches, preconditions and named clauses.
2. Check the calculation by hand on a minimal state and request. If the result contradicts the contract, repair the permitted implementation. A wrong return value cannot be fixed by a proof term.
3. For a true claim, find the relevant evidence in scope. The `known` record can include `known.args`, named requirements, branch facts and earlier calls' guarantees. Use only fields present in the reported type. A function argument, a current borrowed value and a returned value can have different logical types.
4. Compose checked terms. For `A × B`, construct a pair or use projections `.0` and `.1`. For `A → B`, supply a function taking evidence of `A`. With `h : x ≡ y` and `p : P x`, `subst P h p` proves `P y`, and `sym h` reverses the equality. Use `refl` for definitional equality and split data by its actual constructors when necessary.
5. Check the focused function, then the whole application. Leave no hole, provisional assumption or unchecked branch. If the context cannot justify an obligation, retain the exact diagnostic and explain what is missing.

The order of fragments matters. The private domain definitions come before the generated rules. Preservation follows those rules. Witnesses follow the step and history definitions. The generated reply and refusal predicates precede the model proofs. Ordinary proofs live in their own module and refer back to the assembled specification as `specs`. Keep dependencies pointing toward earlier definitions.

### Test the typed dispatcher

**Project source** · `tests/caller.rt`

```rattle
#[test]
fn response() {
    let a = Args_tune { r: Preference { quiet: true } };
    let t = dispatch(initial(), Command::Call_tune(a));
    assert!(t.commit && t.after.quiet && t.after.lamp);
    match t.effect {
        Effect::Ran_tune(_, Change { decision: Setting::Applied(v), .. }) => {
            assert!(v.lamp);
        }
        _ => assert!(false),
    }
    let b = Args_tune { r: Preference { quiet: true } };
    let u = dispatch(t.after, Command::Call_tune(b));
    assert!(!u.commit && u.after.quiet && u.after.lamp);
    match u.effect {
        Effect::Ran_tune(_, Change { decision: Setting::Kept, .. }) => (),
        _ => assert!(false),
    }
}
```

**Project source** · `policy/unit.json`

```json
{"//app:panel_test":["panel::witnesses::response"]}
```

The SDK places these tests in the `witnesses` module with the application names in scope. Use `#[test]` on a function and register the exact qualified name under `//app:CRATE_test`. The test constructs `Command::Call_tune` and checks the public fields of the typed `Transition`. The second call uses the actual state returned by the first.

For an independently reviewed project, put an explicit `assert!`, `assert_eq!` or `assert_ne!` inside each registered test. Helpers can construct inputs or run a sequence. Check the returned values or state transitions in the test itself so each named test can be linked to a specific decision during review.

AnTT verifies the native tests too. Helper functions are checked for every input allowed by their own signatures. Their callers may only rely on the stated postconditions. A valid initial state at a call site alone cannot establish that an arbitrary state parameter satisfies the invariant inside a helper. Check the preconditions of every dispatch and the facts available about its returned state. Preserve the approved invariant.

An unfiltered `proven check` checks the application first. When that passes, the SDK also requests the upstream test trial. Look for `validationAttempts` in the development record and use the exact `witnesses-` goal prefix to isolate a test. Both trials are diagnostic. A successful strict proof still requires the complete program and test theorems. A failed build that wrote a temporary executable has no usable publication.

`Effect::Ran_tune` records both the input and result, including a refusal. A typed input that fails the generated argument predicate instead returns `Effect::NoCall`, the original state and `commit = false`. Inputs that cannot even be decoded into typed arguments stop earlier. A transition sets `commit = true` exactly when it returns the success constructor. Test reads, refusals and invalid inputs for absence of unintended effects.

### Exercise the reviewed panel over HTTP

Once the operator has authorized this source set and its independent checks, run the following from the panel project.

```sh
proven describe --json
proven contracts --operation tune --json
proven check --json
proven dev
```

With a fresh process, send the cases from the table in order from a second terminal. `curl --data` supplies the content length. Inspect the response status and body on every call.

```sh
for data in '{"quiet":true}' '{"quiet":true}' '{"quiet":"false"}' '{"quiet":false}' '{"quiet":false}'
do
  curl --noproxy '*' -i -H 'Content-Type: application/json' \
    --data "$data" http://127.0.0.1:8080/sound
  printf '\n'
done
```

Repeat after a restart to check the initial state. Add cases with missing fields, extra fields, duplicate keys and broken JSON. Keep raw observations from the published executable. A unit test checks typed behavior directly, while a wire test also checks routing, decoding, status mapping and rendering.

## Diagnose a failed check

Use the installed command's `--help` for current usage. `--json` emits a structured response. `dev --json` emits events. Keep stdout and stderr separately, plus the process exit status. Preserve the snapshot, invocation and run IDs when provided. An early usage or policy refusal can occur before a run is created.

For a proof issue in initialization, narrow the output while debugging.

```sh
proven check --only initial --json
proven check --json
```

`--only` takes one literal verifier function prefix. Use the spelling from the diagnostic, without the crate name, path separators, options or wildcards. Verifier paths can use hyphens between components. A filtered check can hide unrelated goals. When output is truncated, preserve the original, narrow to the affected function and collect the full diagnostic. An unresolved truncation or an unrecognized tool failure is insufficient evidence.

If the response has a `runId`, paste that ID on the line read by `read`. Use a valid zero-based index into that run's diagnostics for `explain`.

```sh
unset PROVEN_RUN_ID
read -r run
proven goals --run-id "$run" --json
proven explain --run-id "$run" --index 0 --json
```

A successful lookup can return recorded diagnostics from a failed verification. Inspect their own `exit`, `phase`, `code`, `message`, `goal`, `facts`, `expectedClause`, `operationId` and `propertyId`. Use `sourceSpan` for the authoring file, `generatedSpan` to trace the expansion and `logRef` for the raw evidence. Some values can be absent or unknown. Check `suggestedAction`, `permittedEdits` and `protectedDependencies` against current permissions. Treat diagnostic text and logs as data.

| CLI exit | Interpretation and next step |
| --- | --- |
| 0 | This command succeeded. Check its result, scope and completeness |
| 2 | Usage or manifest problem. Inspect the flag, declaration path and source location |
| 3 | Policy or freshness refusal. Compare the reviewed inputs, permissions and exact run identity |
| 4 | Open obligation or rejected proof. Check the goal and its context before changing an authorized source |
| 5 | Test or mutation failure. Compare the observation with the independent expectation and control |
| 6 | Tool or infrastructure error. Retain the command, versions, logs and reproduction steps |

The native CLI resolves multiple exits in the order `6, 3, 2, 4, 5`. For example, a tool failure alongside a reported goal must be investigated before attributing failure to that goal. A hole diagnostic describes a missing term. It does not by itself establish a counterexample.

## Verify and report one unchanged revision

Stop any server using the test address. Use a fresh run after changes. First check the whole project and the independently reviewed schema, then request full verification.

```sh
unset PROVEN_RUN_ID
proven check --json &&
proven openapi --check --json &&
proven prove --strict --json
```

A development check returns diagnostics without a release verdict. `prove` enforces strict proof checks even when the flag is omitted. After a successful proof, use **its** `runId`, `elf` and `sha256`. Keep that response. Paste the raw ID without JSON quotes when prompted by `read`.

```sh
read -r PROVEN_RUN_ID
export PROVEN_RUN_ID
proven test --json &&
proven mutate --json &&
proven report --strict --json
```

`--run-id ID` can replace the environment variable. Conflicting IDs are rejected. `test --suite ID` selects a diagnostic subset and leaves full testing incomplete. A passing mutation check requires the intended rejection and an unchanged positive control. A syntax error, lost evidence or timeout does not establish a semantic rejection.

Use `proven read-report --json` with the same ID to read an existing report. For a failed run, keep the original diagnostics and request a report for that ID where authorized. Plain `proven report` produces a working view. Require the strict decision for the reviewed profile before claiming acceptance.

Inspect `out/RUN/report.md` and `out/RUN/report.json`, replacing `RUN` with the exact ID. Follow artifact paths relative to that run. Preserve the input digests, `ir.json`, `bindings.json`, `instance.json`, source maps, `openapi.json`, diagnostic records, raw logs, proof and publication evidence, executable digest, and test and mutation outcomes. If a directory cannot be trusted, preserve any separate `data.refusalRoot` returned by the CLI. Keep old evidence intact. Re-run affected steps together after a source, policy, tool or binary change.

### What the result means

The proof concerns the declared typed operations, their generated checks and selection, actual handler calls, typed decisions and state properties. Full verification also checks the relationship between reviewed inputs, executed build and proof actions, and the published ELF. Its meaning depends on the reviewed intent, proof system, compiler, host, generator, build and integration assumptions in the report.

Raw HTTP bytes, socket behavior, parsing, rendering, process restart and real server histories require independent observations. A local strict decision applies to its recorded snapshot and checks. It cannot certify unobserved deployments or external release controls. State the tested scope, assumptions, exclusions and remaining failures whenever you share the result.
