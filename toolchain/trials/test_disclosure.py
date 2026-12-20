"""Independent disclosure controls. The underlying SDK records remain byte-exact."""

import copy
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import disclosure
from toolchain.trials.channel import Refusal, canonical, decode


class Display(unittest.TestCase):
    def cases(self, tests):
        full = {
            "command": "test",
            "exit": 0,
            "complete": True,
            "data": {"tests": tests},
            "diagnostics": ["retain"],
        }
        expected = copy.deepcopy(full)
        del expected["data"]["tests"]["quickstart"]["detail"]["cases"]

        def message(value):
            return {
                "jsonrpc": "2.0",
                "id": 9,
                "result": {
                    "isError": False,
                    "content": [
                        {"type": "text", "text": canonical(value).decode().strip()}
                    ],
                    "structuredContent": value,
                },
            }

        def text(value):
            return (
                "proven test  TESTED  (exit 0)\n  tests  "
                + canonical(value["data"]["tests"]).decode()
            )

        def encoded(value):
            return canonical(value).decode()

        for packet, encoding in [
            ({"mcp": "{}"}, lambda msg: encoded(message(msg))),
            ({"argv": ["test", "--json"]}, encoded),
            ({"argv": ["test"]}, text),
        ]:
            reply = {
                "layer": "sdk",
                "answer": {"code": 0, "stdout": encoding(full), "stderr": "trace"},
            }
            original = copy.deepcopy(reply)
            safe = disclosure.view({"request": packet}, reply)
            self.assertEqual(reply, original)
            self.assertEqual(safe, dict(reply["answer"], stdout=encoding(expected)))
            self.assertNotIn("SECRET-PROBE", safe["stdout"])
        original = message(full)
        original["result"]["content"][0]["text"] = "{}"
        with self.assertRaises(Refusal):
            disclosure.view(
                {"request": {"mcp": "{}"}},
                {"layer": "sdk", "answer": {"code": 0, "stdout": encoded(original)}},
            )

    def test_views(self):
        self.cases(
            {
                "quickstart": {
                    "passed": True,
                    "detail": {"cases": [{"target": "SECRET-PROBE"}], "passed": True},
                },
                "other": {"detail": {"source": "observed"}, "passed": False},
            }
        )

    def test_refusal(self):
        raw = {"code": 3, "stdout": "", "stderr": "actual reason"}
        self.assertEqual(
            disclosure.view(None, {"layer": "model-boundary", "answer": raw}), raw
        )
        self.assertEqual(
            disclosure.view({"request": {}}, {"layer": "operator", "answer": raw}), raw
        )

    @unittest.skipUnless(
        os.getenv("PROVEN_RETAINED_STATE"), "requires actual SDK test result"
    )
    def test_installed_shape(self):
        self.cases(
            decode(Path(os.environ["PROVEN_RETAINED_STATE"]).read_bytes())["tests"]
        )


if __name__ == "__main__":
    unittest.main()
