"""Reviewed one-at-a-time controls. Never alter the authority or its declared business rules."""

from dataclasses import dataclass
from difflib import unified_diff
from pathlib import Path
import shutil

from toolchain.actions import require

MAIN = "app/src/main.rt"
SPEC = "app/specs/Lib.antt"
PROOF = "app/proofs/Lib.antt"
REQUEST = "requires arg_r { specs.ValidRequest r }"
STEP = ("dispatch", "step", "specs.Step")
HISTORY = """pub initial-returns-clause-history {𝓁} : needs.initial-returns-clause-history-goal {𝓁}
initial-returns-clause-history known = specs.history"""
INDUCTION = """pub history : History
history s t [] valid eq = subst ValidStock (sym eq) valid
history s t (pair ∷ xs) valid chain = history pair.1.after t xs (preserves s pair.0 pair.1 valid chain.0) chain.1"""
SHARED = """  G.instantiate g7-app D.keys D.legal (g7-spec init) ok
      g7-validator g7-checks g7-handlers (g7-laws init) D.plan D.aligned"""
WITNESSES = "initial-returns-clause-examples known = specs.witnesses"
READ = "Transition { after: s, commit: false, effect: Effect::Ran_get_inventory(id, o) }"
CHARGE = "Transition { after: o.next, commit: commit, effect: Effect::Ran_reserve(r, o) }"
REFUSAL = """if quantity > available {
            return Outcome { decision: Reservation::InsufficientStock, next: s };"""
ECHO = "Transition { after: s, commit: false, effect: Effect::Ran_echo(a, o) }"


@dataclass(frozen=True)
class Case:
    name: str
    claims: str
    witness: str
    binding: str
    # (function, named clause or empty for anonymous, required statement fragment)
    goal: tuple[str, str, str] | None
    edits: tuple[tuple[str, str, str], ...]
    project: str = "inventory"


CASES = (
    Case("shared", "G7", "The initial invariant alone cannot instantiate G.Instance.",
         "theorem", None, ((SPEC, SHARED, "  ok"),)),
    Case("route", "G7", "GET /health selects health. Skipping its scan misses this endpoint.",
         "coverage", ("proven_scan_1", "", "specs.g7-scan-1"),
         ((MAIN, "proven_add_1(proven_same(&[ 71, 69, 84 ], method), proven_match_1_0(segments), rest)",
           "rest"),)),
    Case("handler", "G7", "GET /inventory/1 selects get_inventory. reserve rejects this command.",
         "coverage", ("proven_apply", "applied", "specs.g7-applied"),
         ((MAIN, "ProvenKey::At_get_inventory => proven_apply_get_inventory(s, segments, input),",
           "ProvenKey::At_get_inventory => proven_apply_reserve(s, segments, input),"),)),
    Case("argument", "G7 V08 V09", "Seed, GET /inventory/1. Product 1 has 10, product 2 has 4.",
         "arguments", STEP, ((MAIN, "let o = get_inventory(s, id);",
                              "let o = get_inventory(s, if id == 1 { 2 } else { 1 });"),)),
    Case("write", "G7 V08 V09", "Seed, GET /inventory/1. Keep (10,4). The edit commits (0,4).",
         "result", STEP, ((MAIN, READ, READ.replace("s, commit: false", "Stock { a: 0, b: s.b }, commit: true")),)),
    Case("contradiction", "SI02 T03 V08", "Seed, (1,3) is admissible. No q satisfies both 1 ≤ q and q ≤ 0.",
         "theorem", ("dispatch", "arg_r", "r.quantity ≤ 0"),
         ((MAIN, REQUEST, "requires arg_r { specs.ValidRequest r × (r.quantity ≤ 0) }"),)),
    Case("equality", "SI02 T03 V02 V08", "Seed, (1,10) and (2,4) both succeed at equality.",
         "theorem", ("dispatch", "arg_r", "r.quantity ≢ s.a"),
         ((MAIN, REQUEST, "requires arg_r { specs.ValidRequest r × (r.id ≡ 1 → r.quantity ≢ s.a) "
                          "× (r.id ≡ 2 → r.quantity ≢ s.b) }"),)),
    Case("branch", "SI02 T03 V02", "Seed, (3,1) requires UnknownProduct. InsufficientStock is wrong.",
         "source", ("reserve", "decision", "specs.Decision"),
         ((MAIN, "Outcome { decision: Reservation::UnknownProduct, next: s }",
           "Outcome { decision: Reservation::InsufficientStock, next: s }"),)),
    Case("clause", "T03 V03 V08", "Seed, (1,3). Decision and frame alone permit a false remaining balance.",
         "projection", STEP, ((MAIN, "    ensures balance { specs.Balance s r result }", ""),)),
    Case("induction", "T03 V10", "The general History proof is required even if a finite trace succeeds.",
         "integrity", ("initial", "history", "specs.History"),
         ((PROOF, HISTORY, ""), (SPEC, INDUCTION, ""))),
    Case("stutter", "SI02 V08 V10", "Seed, (1,3) reports 7. A stuttering update leaves 10.",
         "result", STEP, ((MAIN, CHARGE, CHARGE.replace("after: o.next", "after: s")),)),
    Case("refusal", "SI02 V04", "Seed, (1,11) requires unchanged (10,4). The edit returns (0,4).",
         "source", ("reserve", "reject", "specs.RejectSame"),
         ((MAIN, REFUSAL, REFUSAL.replace("next: s", "next: Stock { a: 0, b: s.b }")),)),
    Case("witness-link", "SI02 T03", "The initial proof must discharge Coverage using concrete traces.",
         "integrity", ("initial", "examples", "(10 ≤ 1000000 × 4 ≤ 1000000) ×"),
         ((PROOF, WITNESSES, WITNESSES.replace("specs.witnesses", "?")),)),
    Case("stateless-write", "G7", "POST /echo with the admitted sample. A commit is forbidden.",
         "result", STEP, ((MAIN, ECHO, ECHO.replace("commit: false", "commit: true")),), "echo"),
)


def prepare(reference: Path, folder: Path, case: Case):
    """Materialize isolated generated files, with exact preimages and no metadata regeneration."""
    candidate = folder / "input"
    shutil.copytree(reference, candidate)
    diff = []
    sites = {}
    for path, before, after in case.edits:
        original = (reference / path).read_bytes().decode("utf-8")
        require(path in (MAIN, SPEC, PROOF) and path not in sites and before != after
                and original.count(before) == 1, f"ambiguous fixture: {case.name} {path}")
        sites[path] = original[:original.index(before)].count("\n") + 1
        changed = original.replace(before, after)
        (candidate / path).write_bytes(changed.encode())
        diff.extend(unified_diff(original.splitlines(True), changed.splitlines(True),
                                 fromfile="approved/" + path, tofile="candidate/" + path))
    (folder / "change.diff").write_text("".join(diff))
    return candidate, sites
