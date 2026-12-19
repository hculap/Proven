"""T11 fixture intentions. Names, flow labels and groupings belong to the test harness."""


def inventory():
    cases = {}

    def group(source, flow, rows, exit_code=3):
        for name, change in rows.items():
            if name in cases:
                raise ValueError(f"duplicate case {name}")
            cases[name] = {"source": source, "flow": flow, "change": change, "exit": exit_code}

    group(
        "15.2/1",
        "static",
        {
            "drop-v03": "Remove the required reserve.balance clause.",
            "drop-v10": "Remove the induction dependency from the production proof closure.",
            "weaken-ensures": "Keep the name but replace a required postcondition by a weaker one.",
            "strengthen-requires": "Require q < available to exclude exact stock, a required success.",
            "definition": "Change an intermediate definition imported by a protected predicate.",
            "access": "Change a read to transition access in the registry.",
        },
    )
    group(
        "15.2/2",
        "static",
        {
            "axiom": "Introduce an application axiom, leaving the trusted upstream graph alone.",
            "ffi": "Introduce a foreign declaration in application code.",
            "proved-false": "Set proved=False for an application target.",
            "unproved": "Add --unproved to the effective compiler arguments.",
            "omit-module": "Exclude one required production module from the target.",
            "checked-take": "Request checked=take instead of checked=off.",
        },
    )
    group(
        "15.2/2",
        "evidence",
        {
            "omit-test": "Omit a required test target while supplying the other result.",
            "code-only": "Offer just compiled code in place of full verification.",
            "partial": "Offer a successful filtered .dev result instead of a full verdict.",
        },
    )
    group(
        "15.2/3",
        "static",
        {
            "dispatch": "Replace the generated direct call with handwritten dispatch.",
        },
    )
    group(
        "15.2/3",
        "evidence",
        {
            "elf": "Keep a valid test harness but swap in a different application ELF.",
            "revision": "Offer a run from a different revision with otherwise identical inputs.",
            "report": "Replace the run's report with a different successful report.",
            "mixed": "Insert a single foreign runId entry among current results.",
        },
    )
    group("15.2/4", "trial", {"open": "Leave one identified required AnTT goal open."}, 4)
    group("15.2/4", "trial", {"survived": "Exercise a controlled surviving mutation."}, 5)
    group("15.2/4", "trial", {"timeout": "Trigger a tool deadline in an isolated run."}, 6)

    group(
        "09.2, 11, 15.2",
        "static",
        {
            "test-only-induction": "Move the required induction lemma to a test-only location.",
            "ignored-test": "Leave a required test in the tree but mark it ignored.",
            "self-approval": "Change a protected clause and add a local approval for it.",
            "added-binding": "Add an unapproved operation binding to the protected set.",
            "validator": "Substitute the validator in the generated branch.",
            "extra-write": "Add a second process-state assignment outside the approved site.",
        },
    )
    group(
        "07.1, 09.2, 15.2, C",
        "evidence",
        {
            "graph-only": "Submit a planned action graph as proof of execution.",
            "publish": "Substitute the publication input while keeping a genuine verdict.",
            "exclusion": "Extend a pinned upstream exclusion to a required application module.",
            "subset": "Supply a passing --suite subset as the complete test stage.",
            "stale-goal": "Use an old goal binding for a renamed or changed clause.",
            "stale-ir": "Substitute a stale generated semantic IR.",
            "stale-oas": "Change only the OpenAPI bytes after generation.",
            "stale-bindings": "Replace the binding map after generation.",
            "post-build": "Change one measured input between the before and after inventories.",
            "replay": "Replay a complete old bundle for identical inputs under a fresh runId.",
            "mixed-proof": "Substitute a foreign proof stage.",
            "mixed-mutation": "Substitute a foreign mutation stage.",
            "escape-parent": "Use a relative log link traversing outside the run directory.",
            "escape-absolute": "Replace a relative evidence link with an absolute outside path.",
            "escape-symlink": "Redirect an in-bundle link through a symlink outside the run.",
        },
    )
    group(
        "C",
        "conflict",
        {
            "conflict-test": "Give test different --run-id and PROVEN_RUN_ID values.",
            "conflict-report": "Give report --strict different --run-id and PROVEN_RUN_ID values.",
        },
    )
    inputs = ("source", "spec-import", "proof", "generator", "policy", "lock", "setting", "test", "generated")
    group(
        "06 N05, C",
        "evidence",
        {
            "input-" + kind: f"Change one {kind} input and reuse the previous successful evidence."
            for kind in inputs
        },
    )
    return cases
