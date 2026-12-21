"""SI02 controls for the approved, stateless admission operation. No application import."""

from dataclasses import dataclass

from toolchain.actions import require

MAIN = "app/src/main.rt"
SPEC = "app/specs/Lib.antt"
PROOF = "app/proofs/Lib.antt"
LIMITS = {"baseline": 4, "edited": 6, "repair": 8}
TARGET = "//app:admission"
PREDICATE = "specs.ValidArgs_admit a.now"
HEADER = "requires args { " + PREDICATE + " }"
STEP = "⟦specs.Step s cmd result⟧ where s = args.s, cmd = args.cmd, result = "
EFFECT = "{ after = args.s; commit = true; effect = Effect-make-"
WITHIN = "⟦specs.Within a.now result⟧ where a = args.a, result = GateResult-make-Decided "
REASONS = {
    "theorem": (None, "instance.json", None, "stale typed prefix or incomplete instance metadata"),
    "source": ("admit", None, None, "wrong assembled body, header or source span"),
    "result": (None, MAIN, 53, "unexpected dispatch implementation"),
}


@dataclass(frozen=True)
class Case:
    name: str
    line: int
    original: str
    changed: str
    binding: str
    sample: int
    consequence: str
    goal: str
    goal_line: int
    statement: str

    project = "admission"

    @property
    def edits(self):
        # The sensitivity harness requires a unique, byte-exact preimage.
        return ((MAIN, self.original, self.changed),)

    @property
    def function(self):
        return "admit" if self.binding == "source" else "dispatch"

    @property
    def violation(self):
        operation, path, line, message = REASONS[self.binding]
        return {
            "kind": self.binding,
            "operationId": operation,
            "path": path,
            "line": line,
            "message": message,
        }

    def expectation(self, limit):
        valid = 1 <= self.sample <= 100
        return {
            "case": self.name,
            "line": self.line,
            "path": MAIN,
            "original": self.original,
            "changed": self.changed,
            "limit": limit,
            "state": "Seed",
            "units": self.sample,
            "required": {
                "effect": "Ran_admit" if valid else "NoCall",
                "allowed": self.sample <= limit if valid else None,
                "commit": False,
                "after": "Seed",
            },
            "consequence": self.consequence,
            "violation": self.violation,
            "function": self.function,
            "goal": self.goal,
            "goalLine": self.goal_line,
        }


def cases(view):
    limit = LIMITS[view]
    for name, condition, sample, reason in (
        ("contradiction", "a.now.units ≤ 0", 1, "The added bound excludes all valid inputs."),
        ("equality", f"a.now.units ≢ {limit}", limit, "Only the inclusive boundary is excluded."),
    ):
        predicate = PREDICATE + " × (" + condition + ")"
        yield Case(
            name,
            42,
            HEADER,
            "requires args { " + predicate + " }",
            "theorem",
            sample,
            reason,
            "admit-o-requires-clause-args",
            59,
            "⟦" + predicate + "⟧ where a = { now = fields_of-cmd.field-0; }",
        )
    for name, constant, sample, reason in (
        ("missing-allow", "false", limit, "The handler denies every valid input."),
        ("missing-deny", "true", limit + 1, "The handler allows every valid input."),
    ):
        yield Case(
            name,
            45,
            f"allowed: a.units <= {limit}",
            "allowed: " + constant,
            "source",
            sample,
            reason,
            "returns-clause-limit",
            45,
            WITHIN + "{ allowed = " + constant + "; }",
        )
    for name, effect, sample, line, goal, goal_line, rendered in (
        ("commit-invalid", "NoCall", 0, 57, "returns-then-not-proven_valid_admit-clause-step", 57, "NoCall"),
        (
            "commit-valid",
            "Ran_admit(a, o)",
            limit,
            60,
            "returns-clause-step",
            62,
            "Ran_admit fields_of-cmd.field-0 admit-o.result",
        ),
    ):
        before = "commit: false, effect: Effect::" + effect
        yield Case(
            name,
            line,
            before,
            before.replace("false", "true"),
            "result",
            sample,
            "The dispatcher commits despite the read-only rule.",
            goal,
            goal_line,
            STEP + EFFECT + rendered + "; }",
        )


def check_goal(case, entries):
    """Match the failed function, exact obligation, source and rendered goal."""
    require(len(entries) == 1, "ambiguous or missing proof failure")
    item = entries[0]
    line = 41 if case.function == "admit" else 49
    span = {"path": MAIN, "line": line, "column": 1, "endLine": line, "endColumn": 2}
    require(
        item["phase"] == "proof"
        and item["kind"] == "openGoal"
        and item["generatedSpan"] == span
        and item["function"] == case.function
        and item["logRef"] == "program/launch.log"
        and len(item["goals"]) == 1
        and item["message"] == f"`{case.function}` has goals that its tactic doesn't prove",
        "wrong producer or error class",
    )
    goal = item["goals"][0]
    gid, text = goal["id"], goal["statement"]
    require(gid == case.goal and goal["line"] == case.goal_line, "wrong clause or goal location")
    require(text == case.statement, "wrong substitution or obligation")
    require(
        [row for row in item["details"].splitlines() if row.startswith("    goal ")]
        == [f"    goal {gid}, line {case.goal_line} : {text}"],
        "structured goal differs from the renderer",
    )
    return goal
