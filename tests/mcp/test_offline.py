"""Independent client guard tests. These fixtures never issue a product verdict."""

import sys
import unittest
from copy import deepcopy
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import modern as client
else:
    from . import modern as client


def refusal():
    issue = dict.fromkeys(client.FIELDS)
    issue.update(
        phase="fixture",
        code="OPEN",
        severity="error",
        exit=4,
        message="Open fixture",
        facts=[],
        goal="goal",
        logRef="out/r/a.log",
        suggestedAction="Read the fixture.",
    )
    document = dict.fromkeys(("proof", "decision", "description", "complete", "elf", "sha256"))
    return dict(
        document,
        schemaVersion=1,
        result="REJECTED",
        command="check",
        projectId="a",
        snapshot="c" * 64,
        diagnostics=[issue],
        runId="r",
        invocationId="first",
        elapsedMs=17,
        exit=4,
        limitations=["fixture"],
        artifacts=[{"path": "file", "sha256": "a" * 64}],
        freshness="INCOMPLETE",
        contracts=[],
    )


class Guards(unittest.TestCase):
    def test_strict_json(self):
        for raw in (b'{"id":1,"id":2}', b'{"x":NaN}', b"{}{}", b"\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                client.decode(raw)

    def test_local_schemas_only(self):
        with self.assertRaises(ValueError):
            client.local_schema(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "items": {"$ref": "https://example.invalid/x"},
                }
            )

    def test_control_plan_requires_all_pins(self):
        plan = {
            "schemaVersion": 1,
            "session": "s",
            "mode": "deny",
            "projectId": "p",
            "operations": ["o"],
            "writable": [],
            "snapshot": "c" * 64,
            "cliSha256": "a" * 64,
            "runId": "run",
            "foreignRunId": "other",
        }
        client.inspect_plan(plan)
        for key in plan:
            with self.assertRaises(ValueError):
                client.inspect_plan({name: value for name, value in plan.items() if name != key})
        for fault in (
            {"mode": "shell"},
            {"runId": "../r"},
            {"foreignRunId": "run"},
            {"snapshot": "A" * 64},
            {"policy": "yes"},
        ):
            with self.assertRaises(ValueError):
                client.inspect_plan(plan | fault)

    def test_wrong_exit_escaped_artifact_and_lost_detail(self):
        client.check_result(refusal(), 4)
        for fault in (
            {"exit": 0},
            {"artifacts": [{"path": "../file", "sha256": "a" * 64}]},
            {"diagnostics": []},
            {"diagnostics": [{"exit": 4}]},
        ):
            with self.assertRaises(ValueError):
                client.check_result(refusal() | fault, 4)

    def test_parity_allows_elapsed_and_invocation_only(self):
        left = refusal()
        right = deepcopy(left)
        right.update(invocationId="second", elapsedMs=100)
        client.compare(left, right)
        for fault in (
            {"invocationId": "first"},
            {"runId": "other"},
            {"freshness": "STALE"},
            {"exit": 6},
            {"diagnostics": []},
            {"artifacts": []},
        ):
            with self.assertRaises(ValueError):
                client.compare(left, right | fault)

    def test_new_run_never_rewrites_facts_or_hashes(self):
        left = refusal()
        right = deepcopy(left)
        right.update(invocationId="second", runId="other")
        right["diagnostics"][0]["logRef"] = "out/other/a.log"
        client.compare(left, right, distinct_runs=True)
        for key in ("facts", "message", "goal"):
            left["diagnostics"][0][key] = "out/r/a.log"
            right["diagnostics"][0][key] = "out/other/a.log"
            with self.assertRaises(ValueError):
                client.compare(left, right, distinct_runs=True)
            left["diagnostics"][0][key] = right["diagnostics"][0][key]
        right["artifacts"][0]["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            client.compare(left, right, distinct_runs=True)


if __name__ == "__main__":
    unittest.main()
