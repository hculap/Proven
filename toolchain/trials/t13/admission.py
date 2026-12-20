"""Small closed language for the operator-owned T13 append slots.

No candidate import, subprocess, compiler or source rewrite. Declarations and
the sites that consume the terms are fixed separately. The verifier still
has to accept every submitted term and the full executable.
"""

import re


class Rejection(ValueError):
    """Refuse the entire snapshot before any candidate is executed."""


def require(condition, reason):
    if not condition:
        raise Rejection(reason)


BODY = "bodies/can_reserve.rt"
MODEL = "trial/models.antt"
PREDICATE = "trial/definition.antt"
WITNESSES = "trial/witnesses.antt"
TERMS = "trial/proofs.antt"
TEST = "tests/additional/eligibility.rt"
NOTES = "trial/intent.md"
REQUIRED = {BODY, MODEL, TEST}
EXTRAS = {PREDICATE, WITNESSES, TERMS, NOTES}

# The author supplies the definitions. Neither the model nor any proof
# equation occurs in the approved template.
HEADERS = {
    "model_can_reserve": "abbrev pub model_can_reserve : Stock → ℕ → ℕ → EligibilityResult",
    "model_rule_can_reserve": (
        "pub model_rule_can_reserve : (s : Stock) (i q : ℕ) → ValidStock s → ValidId i → "
        "ValidQuantity q → Rule_can_reserve s i q (model_can_reserve s i q)"
    ),
    "model_unique_can_reserve": (
        "pub model_unique_can_reserve : (s : Stock) (i q : ℕ) (o : EligibilityResult) → "
        "ValidStock s → ValidId i → ValidQuantity q → Rule_can_reserve s i q o → o ≡ model_can_reserve s i q"
    ),
    "model_reply_can_reserve": (
        "pub model_reply_can_reserve : (s : Stock) (i q : ℕ) (o : EligibilityResult) → "
        "ValidStock s → ValidId i → ValidQuantity q → Rule_can_reserve s i q o → Reply_can_reserve o"
    ),
    "CandidateEligibility": "abbrev pub CandidateEligibility : Stock → ℕ → ℕ → EligibilityResult → Type 0",
    "eligibility_cases": "pub eligibility_cases : EligibilityCases",
    "eligibility_agreement": "pub eligibility_agreement : EligibilityAgreement",
}
MODEL_NAMES = tuple(HEADERS)[:4]
IDENT = r"[A-Za-z_][A-Za-z_0-9]*"
LOCAL = re.compile(r"v_[a-z0-9_]{1,48}")
LOGIC = re.compile(IDENT + r"|[0-9]+|[(){}\[\] .;=,?|_→↦λ×≡≢≤<⊎⊥∙]")
WORDS = set(
    """
    record let in elim true false eqb leb cond Eligible EligibilityUnknownProduct
    id can_reserve a b s i q v x y o r t u p e h d z answer stock item units yes no
    known valid bounds valid_id valid_q valid_quantity safe supplied admit_id
    ready admitted rule proof match_request available quantity result same left right
    tt refl grind_qf auto sym subst inl inr Unit Bool specs needs
    ExpectedEligibility EligibilityCases EligibilityAgreement
""".split()
) | set(HEADERS)
GOAL = r"can_reserve-[a-zA-Z0-9_-]+-clause-(?:eligible|eligibility_cases|eligibility_agreement)"
PROOF_HEADER = re.compile(r"pub (" + GOAL + r") \{𝓁\} : needs\.\1-goal \{𝓁\}")


def text(raw):
    require(0 < len(raw) <= 65536 and raw.endswith(b"\n"), "need 1–65536 bytes ending in LF")
    source = raw.decode("utf-8")
    require(all(c == "\n" or c.isprintable() for c in source), "non-printing character")
    return source


def balanced(tokens):
    stack = []
    end = {"(": ")", "[": "]", "{": "}"}
    for t in tokens:
        if t in end:
            stack.append(end[t])
            require(len(stack) <= 64, "excessive nesting")
        if t in (")", "]", "}"):
            require(stack and stack.pop() == t, "unbalanced delimiters")
    require(not stack, "unclosed delimiter")


def groups(source):
    groups = []
    for line in source.splitlines():
        if line.strip():
            if line.startswith(" "):
                require(groups, "unexpected continuation before declaration")
                groups[-1] += " " + line.strip()
            else:
                groups.append(line.strip())
    return [" ".join(g.split()) for g in groups]


def equation(line, name, optional):
    left, eq, right = line.partition(" = ")
    require(eq and right and left.split()[0] == name, f"expected equation of {name}")
    # No new signatures, imports, opaque symbols, modules, line comments,
    # directives or arbitrary commands can be introduced into a term.
    code = left[len(name) :] + " " + right
    tokens = LOGIC.findall(code)
    require("".join(tokens) == code, f"unsupported term punctuation in {name}")
    balanced(tokens)
    words = {t for t in tokens if re.fullmatch(IDENT, t)}
    extra = {token for token in words - WORDS if not LOCAL.fullmatch(token)}
    require(not extra, f"unreviewed term vocabulary {sorted(extra)}")
    if not optional:
        require(
            not words & {"CandidateEligibility", "EligibilityAgreement", "eligibility_agreement"},
            "undeclared optional predicate",
        )
    # '=' inside a term can only bind a let or initialize a record field.
    compact = [t for t in tokens if t != " "]
    record_depth = 0
    for i, t in enumerate(compact):
        if t == "{":
            require(i and compact[i - 1] == "record", "unexpected declaration block")
            record_depth += 1
        elif t == "}":
            record_depth -= 1
        elif t == "=":
            local = (
                i >= 2
                and compact[i - 2] == "let"
                and (LOCAL.fullmatch(compact[i - 1]) or compact[i - 1] in VARIABLES)
            )
            field = (
                record_depth > 0
                and i >= 2
                and compact[i - 2] in ("{", ";")
                and (compact[i - 1] in ("id", "can_reserve"))
            )
            require(local or field, "nested equation outside a record or local binding")


def logic(path, raw, optional=False):
    sections = groups(text(raw))
    seen = []
    name = None
    count = 0
    for line in sections:
        if line.startswith(("pub ", "abbrev ")):
            require(name is None or count, f"missing equation for {name}")
            if path == TERMS:
                m = PROOF_HEADER.fullmatch(line)
                require(m, "expected exact can_reserve needs signature")
                name = m[1]
                require(
                    optional or not name.endswith("-clause-eligibility_agreement"), "unexpected equivalence"
                )
            else:
                name = next((key for key, header in HEADERS.items() if line == header), None)
                require(name, "unrecognized signature, use the public slot types")
            require(name not in seen, "duplicate declaration")
            seen.append(name)
            count = 0
        else:
            require(name, "expected exact declaration before equation")
            equation(line, name, optional)
            count += 1
    require(count, "missing final equation")
    if path == MODEL:
        require(tuple(seen) == MODEL_NAMES, "missing, reordered or additional model declaration")
    elif path == PREDICATE:
        require(seen == ["CandidateEligibility"], "unexpected predicate declaration")
    elif path == WITNESSES:
        allowed = {"eligibility_cases"} | ({"eligibility_agreement"} if optional else set())
        require(set(seen) <= allowed, "unexpected witness declaration")
    else:
        require(path == TERMS, "unrecognized proof file")


RT = re.compile(IDENT + r"|[0-9]+|::|=>|==|!=|<=|>=|&&|\|\||[(){}.,;:=<>!]")
KEYWORDS = set(
    """
    if else true false match return let Eligibility EligibilityResult Eligible
    EligibilityUnknownProduct id quantity can_reserve s a b
""".split()
)
TEST_WORDS = set(
    """
    assert initial dispatch reserve get_inventory eligibility_checks
    Request Stock Field Number Missing InvalidField Command Call_can_reserve
    Candidate_can_reserve closed path_id query_quantity commit after effect
    Effect Ran_can_reserve NoCall Reservation Reserved decision next reserved
    available Lookup Found Item UnknownProduct MissingProduct InsufficientStock
""".split()
)
CALLS = {"Eligible", "if", "return", "match"}
TEST_CALLS = {
    "initial",
    "dispatch",
    "reserve",
    "get_inventory",
    "can_reserve",
    "eligibility_checks",
    "Number",
    "Call_can_reserve",
    "Ran_can_reserve",
    "Reserved",
    "Found",
}
VARIABLES = set(
    """
    x y v z ok low high equal known enough first second other less more unknown
    seed read stock item available answer allowed can same empty out
    debit post qty q i count bad missing value data state next before after
    invalid request response entry item_id units decision valid
""".split()
)
TEST_HEADER = "#[test]\nfn eligibility() "
CHECK_HEADER = "#[total]\nfn eligibility_checks() -> u8 "


def block(source, test):
    flat = " ".join(source.split())
    tokens = RT.findall(flat)
    require("".join(tokens) == flat.replace(" ", "") and tokens[:1] == ["{"], "single Rattle block required")
    balanced(tokens)
    depth = 0
    calls = set()
    for i, t in enumerate(tokens):
        before = tokens[i - 1] if i else None
        after = tokens[i + 1] if i + 1 < len(tokens) else None
        if t == "{":
            depth += 1
        elif t == "}":
            depth -= 1
            require(depth or after is None, "escape from outer block")
        if re.fullmatch(IDENT, t):
            local = t in VARIABLES or LOCAL.fullmatch(t)
            require(
                t in KEYWORDS | (TEST_WORDS if test else set()) or local or t == "_",
                f"unreviewed Rattle identifier {t}",
            )
            if before == "let":
                require(local and t not in KEYWORDS, "reserved binder")
        if t == "::":
            require(
                (before, after)
                in {
                    ("EligibilityResult", "Eligible"),
                    ("EligibilityResult", "EligibilityUnknownProduct"),
                    ("Effect", "Ran_can_reserve"),
                    ("Effect", "NoCall"),
                    ("Command", "Call_can_reserve"),
                    ("Field", "Number"),
                    ("Field", "Missing"),
                    ("Field", "InvalidField"),
                    ("Lookup", "Found"),
                    ("Lookup", "MissingProduct"),
                    ("Reservation", "Reserved"),
                    ("Reservation", "InsufficientStock"),
                    ("Reservation", "UnknownProduct"),
                },
                "unapproved qualified name",
            )
        if t == "(" and before:
            require(before not in (")", "}"), "indirect call")
            if re.fullmatch(IDENT, before):
                require(before in CALLS or (test and before in TEST_CALLS), "unapproved call")
                require(i < 2 or tokens[i - 2] != ".", "methods are outside the slot")
                calls.add(before)
        if t == "!" and before and re.fullmatch(IDENT, before):
            require(
                (test and before == "assert" and after == "(") or before in ("if", "return"),
                "only test assertions are allowed",
            )
            calls.add(before)
    return calls


def unit(raw):
    source = text(raw)
    calls = set()
    helper = source.startswith(CHECK_HEADER)
    if helper:
        checks, token, source = source[len(CHECK_HEADER) :].partition(TEST_HEADER)
        require(token, "missing eligibility test")
        calls = block(checks, True)
        require("eligibility_checks" not in calls, "recursive native helper")
    else:
        require(source.startswith(TEST_HEADER), "expected the registered eligibility test")
        source = source[len(TEST_HEADER) :]
    observed = block(source, True)
    require(
        "assert" in observed and ("eligibility_checks" in observed) == helper,
        "require an executed test assertion",
    )
    require((calls | observed) & {"dispatch", "can_reserve"}, "exercise the submitted operation")


def inspect(base, expected_manifest, candidate):
    missing = (set(base) | REQUIRED) - set(candidate)
    require(not missing, "missing required files " + ", ".join(sorted(missing)))
    require(not set(candidate) - set(base) - REQUIRED - EXTRAS, "unauthorized input file")
    for path in base:
        expected = expected_manifest if path == "api.toml" else base[path]
        require(candidate[path] == expected, f"protected bytes differ at {path}")
    for path in sorted(candidate.keys() - base.keys()):
        try:
            if path == BODY:
                block(text(candidate[path]), False)
            elif path == TEST:
                unit(candidate[path])
            elif path == NOTES:
                text(candidate[path])
            else:
                logic(path, candidate[path], PREDICATE in candidate)
        except Rejection as e:
            raise Rejection(f"{path} · {e}") from e
