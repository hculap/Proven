"""T02 input mutations. No generator, handler, compiled program or proof imports."""

import hashlib
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

PRD = Path(__file__).resolve().parents[2] / "Proven-PRD.md"
PRD_SHA256 = "1eaa0df7502a518ffb4726e3a725693d674fcbe4428fda6334a5b58352ca8fdd"
QUANTITY = 'Quantity = { base = "u32", min = 1, max = 1000000 }'
RANGE_MARKER = 999983
PATH_ID = 'path = { id = "Id" }'
READ_PATH = 'get = "/inventory/{id}"'
RESERVE_PATH = 'post = "/reservations"'
READ = "[route.get_inventory]"
HEALTH = "[route.health]"
PHASE_FILE = {"declaration": "api.toml", "policy": "api.toml", "body": "body.rt", "assembly": "assembled.rt"}


@dataclass(frozen=True)
class Case:
    name: str
    phase: str
    files: dict[str, str]
    exit_code: int
    # Lines on which the defect can be diagnosed, one-based. Omitted on valid controls.
    lines: tuple[int, ...] = ()


def manifest(profile):
    """Take the two normative fragments from the pinned user input, never app code."""
    raw = PRD.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PRD_SHA256:
        raise ValueError("review T02 expectations against the new PRD before using them")
    base, extension = re.findall(r"```toml\n(.*?)```", raw.decode(), re.DOTALL)
    return {"base": base, "extension": base + "\n" + extension}[profile]


def reorder(text):
    """Move whole tables, keys and inline model fields. TOML table order is immaterial."""
    header, *tables = text.strip().split("\n\n")
    moved = ["\n".join(reversed(header.splitlines()))]
    for table in reversed(tables):
        name, *keys = table.splitlines()
        moved.append("\n".join([name, *reversed(keys)]))
    result = (
        "\n\n".join(moved).replace(
            'Request = { id = "Id", quantity = "Quantity" }',
            'Request = { quantity = "Quantity", id = "Id" }',
        )
        + "\n"
    )
    if result == text or tomllib.loads(result) != tomllib.loads(text):
        raise ValueError("reordering fixture changed the declaration")
    return result


def edit(text, old, new):
    # The extension repeats some base fields. Qualify an edit with its route
    # if it would otherwise be ambiguous.
    if text.count(old) != 1:
        raise ValueError(f"T02 edit lacks a unique anchor {old!r}")
    line = text[: text.index(old)].count("\n") + 1
    return text.replace(old, new), tuple(range(line, line + new.count("\n") + 1))


def with_quantity_change(text):
    return edit(text, QUANTITY, QUANTITY.replace("1000000", str(RANGE_MARKER)))[0]


def declaration_cases(profile):
    text = manifest(profile)

    def case(name, old, new, *, valid=False, related=None):
        changed, lines = edit(text, old, new)
        if new.startswith("#"):
            # A missing key has no source token. The table header is also a valid anchor.
            header = max(
                i for i, line in enumerate(changed.splitlines(), 1) if line.startswith("[") and i < lines[0]
            )
            lines = (*lines, header)
        if related is not None:
            # Either participant in a collision can be the primary diagnostic.
            lines = (*lines, *(i for i, line in enumerate(changed.splitlines(), 1) if line == related))
        return Case(name, "declaration", {"api.toml": changed}, 0 if valid else 2, () if valid else lines)

    yield Case("valid", "declaration", {"api.toml": text}, 0)
    yield case("valid-symbol", HEALTH, "[route.h2_ok]", valid=True)
    yield case("unsupported-format", "format = 1", "format = 2")
    yield case("boolean-format", "format = 1", "format = true")
    yield case("unknown-wire", 'wire = "inventory-v1"', 'wire = "inventory-v2"')
    yield case("unknown-root-key", "format = 1", 'foreign = "x"\nformat = 1')
    yield case("unknown-route-key", HEALTH, HEALTH + "\nunknown = 1")
    yield case("unknown-scalar-key", QUANTITY, QUANTITY.replace(" }", ", modulo = true }"))
    yield case("invalid-model-type", 'ok = "Health"', 'ok = "Missing"')
    yield case("missing-ok", 'ok = "Health"', "# no response model")
    yield case("missing-body-type", 'body = "Request"', 'body = "Missing"')
    yield case("unresolved-field", 'available = "Units" }\nRequest', 'available = "Missing" }\nRequest')
    yield case("unresolved-scalar", 'reserved = "Quantity"', 'reserved = "Unresolved"')
    yield case("unsupported-scalar", QUANTITY, QUANTITY.replace("u32", "f64"))
    yield case("nested-model", 'Health = { ok = "bool" }', 'Health = { ok = "Item" }')
    yield case("cyclic-model", 'Health = { ok = "bool" }', 'Health = { ok = "Health" }')
    yield case("input-bool", 'quantity = "Quantity" }\nReceipt', 'quantity = "bool" }\nReceipt')
    yield case("missing-read-contract", 'contract = "Read"', "# no contract")
    yield case("missing-transition-contract", 'contract = "Reserve"', "# no contract")
    yield case("unknown-contract", 'contract = "Reserve"', 'contract = "Absent"')
    yield case("invalid-access", 'access = "transition"', 'access = "write"')
    yield case("unsupported-method", RESERVE_PATH, 'put = "/reservations"')
    yield case("two-methods", RESERVE_PATH, RESERVE_PATH + '\nget = "/reservations"')
    yield case("expression", "format = 1", "format = 1 + 0")
    yield case("import", "format = 1", 'import = "other.toml"\nformat = 1')
    for name, old, new in [
        ("reversed", "min = 1", "min = 1000001"),
        ("negative", "min = 1", "min = -1"),
        ("overflow", "max = 1000000", "max = 4294967296"),
        ("bool", "min = 1", "min = true"),
        ("float", "min = 1", "min = 1.0"),
        ("missing", "min = 1, ", ""),
    ]:
        yield case("range-" + name, QUANTITY, QUANTITY.replace(old, new))
    for name, symbol in [
        ("non-ascii", '"héalth"'),
        ("leading-digit", "1health"),
        ("leading-underscore", "_health"),
        ("punctuation", "he-alth"),
        ("keyword-rattle", "match"),
        ("keyword-antt", "deriving"),
        ("builtin-id", "openapi"),
        ("normalized-builtin-id", "OPENAPI"),
        ("normalized-id", "HEALTH"),
    ]:
        yield case(
            "symbol-" + name,
            "[route.reserve]",
            f"[route.{symbol}]",
            related=HEALTH if name == "normalized-id" else None,
        )
    yield case("duplicate-id", "[route.reserve]", READ)
    yield case("normalized-type", QUANTITY, QUANTITY + '\nID = { base = "u32", min = 1, max = 65535 }')
    yield case("reserved-field", 'Health = { ok = "bool" }', 'Health = { requires = "bool" }')
    yield case("reserved-model", 'Health = { ok = "bool" }', 'fn = { ok = "bool" }')
    read = READ_PATH + "\n" + PATH_ID
    yield case("missing-path-parameter", read, READ_PATH + "\n# path absent")
    yield case("extra-path-parameter", read, READ_PATH + '\npath = { id = "Id", x = "Id" }')
    yield case("renamed-placeholder", READ_PATH, 'get = "/inventory/{sku}"', related=PATH_ID)
    yield case("repeated-placeholder", READ_PATH, 'get = "/inventory/{id}/{id}"')
    yield case("malformed-placeholder", READ_PATH, 'get = "/inventory/{id"')
    yield case("unknown-path-type", read, READ_PATH + '\npath = { id = "Missing" }')
    yield case("same-method-literal-overlap", 'get = "/health"', 'get = "/inventory/1"', related=READ_PATH)
    yield case(
        "same-method-template-overlap", 'get = "/health"', READ_PATH + "\n" + PATH_ID, related=READ_PATH
    )
    yield case("builtin-path-overlap", 'get = "/health"', 'get = "/openapi.json"')
    yield case("different-method-overlap", RESERVE_PATH, 'post = "/inventory/1"', related=READ_PATH)
    yield case(
        "different-method-renamed",
        RESERVE_PATH,
        'post = "/inventory/{other}"\npath = { other = "Id" }',
        related=READ_PATH,
    )
    yield case(
        "different-method-type",
        RESERVE_PATH,
        'post = "/inventory/{id}"\npath = { id = "Quantity" }',
        related=READ_PATH,
    )
    yield case("valid-identical-path", RESERVE_PATH, 'post = "/inventory/{id}"\n' + PATH_ID, valid=True)
    if profile == "extension":
        yield case("query-type", 'query = { quantity = "Quantity" }', 'query = { quantity = "Missing" }')
        yield case("query-symbol", 'query = { quantity = "Quantity" }', 'query = { fn = "Quantity" }')
    changed, lines = edit(text, QUANTITY, QUANTITY.replace("1000000", str(RANGE_MARKER)))
    yield Case("baseline-input-shape", "policy", {"api.toml": text}, 0)
    yield Case("unreviewed-range", "policy", {"api.toml": changed}, 3, lines)


def body_cases():
    # Parser-only fixtures, never compiled. The valid controls require the lexer
    # to respect balanced syntax, nested comments and literal delimiters.
    for name, source in {
        "expression": "{ let n = 1; if n == 1 { n } else { 0 } }",
        "block-comment": "{ /* } /* { */ } */ 0 }",
        "line-comment": "{ // } {\n 0 }",
        "string": '{ let token = "}"; 0 }',
        "char": "{ let token = '}'; 0 }",
        "byte": "{ let token = b'{'; 0 }",
        "raw-string": '{ let token = r#" } { "#; 0 }',
        "escaped-string": r'{ let token = "\" }"; 0 }',
    }.items():
        yield Case("body-valid-" + name, "body", {"body.rt": source}, 0)
    for name, source in {
        "missing-block": "1",
        "missing-end": "{ 1",
        "prefix": "let n = 0; { n }",
        "second": "{ 0 } { 1 }",
        "suffix": "{ 0 } fn f() {}",
        "unclosed-comment": "{ 0 /* }",
        "line-escape": "{ 0 } // {\n fn x() {}",
        "literal-escape": '{ let x = "{"; 0 } fn x() {} // }',
        "raw-escape": '{ let x = r#"{ "#; 0 } fn x() {} // }',
        "nested-escape": "{ 0 /* /* */ { */ } fn x() {} // }",
        "function": "{ fn f() {} 0 }",
        "type": "{ type Units = u64; 0 }",
        "struct": "{ struct Extra {} 0 }",
        "enum": "{ enum Choice { First } 0 }",
        "module": "{ mod extra; 0 }",
        "constant": "{ const X: u32 = 0; X }",
        "macro": "{ println!(); 0 }",
        "spaced-macro": "{ println /* gap */ !(); 0 }",
        "include": '{ include_str!("other.rt") }',
        "attribute": "{ #[unconfined] 0 }",
        "extern": '{ extern "C" { fn f(); } 0 }',
        "import": "{ use crate::other; 0 }",
        "ghost": "{ ghost { from X use Y }; 0 }",
        "shadow-specs": "{ let specs = 1; specs }",
        "shadow-types": "{ let types = 1; types }",
        "shadow-target": "{ let reserve = 1; reserve }",
        "shadow-result": "{ let result = 1; result }",
        "shadow-state": "{ let s = 1; s }",
        "shadow-request": "{ let r = 1; r }",
        "identifier-escape": "{ let r#specs = 0; 0 }",
    }.items():
        yield Case("body-" + name, "body", {"body.rt": source}, 3, tuple(range(1, source.count("\n") + 2)))


def assembly_cases():
    header = (
        "#[total]\npub fn reserve(s: Stock, r: Request) -> Outcome\n"
        "    requires stock { specs.ValidStock s }\n"
        "    requires input { specs.ValidRequest r }\n"
        "    ensures balance { specs.Balance s r result }\n"
    )
    body = "{ r }"
    footer = "\n// protected remainder\n"
    expected = header + body + footer
    source = {"header.rt": header, "body.rt": body, "footer.rt": footer}
    yield Case("assembly-valid", "assembly", {**source, "assembled.rt": expected}, 0)
    for name, old, new in [
        ("missing-clause", "    ensures balance { specs.Balance s r result }\n", ""),
        ("weakened-clause", "specs.Balance s r result", "true"),
        ("changed-header", "specs.ValidRequest r", "specs.Known r"),
        ("changed-context", "// protected remainder", "fn extra() {}"),
        ("changed-body", body, "{ s }"),
    ]:
        changed, lines = edit(expected, old, new)
        yield Case("assembly-" + name, "assembly", {**source, "assembled.rt": changed}, 3, lines)


def cases(profile):
    yield from declaration_cases(profile)
    yield from body_cases()
    yield from assembly_cases()
