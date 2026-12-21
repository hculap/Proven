"""Mutation checks using only in-memory copies of digest-verified records."""

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import replay as r

if __name__ == "__main__" and sys.argv[1:2] == ["--capture"]:
    r.DATA = Path(sys.argv.pop(2))
    sys.argv.pop(1)


class RealRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = r.archive(r.DATA)
        cls.e = {k[len(r.PREFIX) :]: v for k, v in cls.files.items() if k.startswith(r.PREFIX)}
        _, cls.admission, cls.tx, cls.runtime = r.handoff(cls.e)
        cls.generated, _, _ = r.generator(cls.files, cls.e, cls.admission, cls.tx)
        cls.events = r.client(cls.e, cls.tx)
        cls.library = r.load(cls.e["result/cold/window.json"])["runtime"]

    def test_command_swap_rehashed(self):
        changed = copy.deepcopy(self.tx)
        path = "result/changed/command.json"
        command = r.load(self.e[path])
        command["argv"][-1] = "//app:unrelated"
        raw = json.dumps(command).encode()
        changed[3]["commandSha256"] = r.sha(raw)
        with self.assertRaisesRegex(ValueError, "changed argv"):
            r.client({**self.e, path: raw}, changed)

    def test_reordered_events(self):
        changed = copy.deepcopy(self.tx)
        path = "result/changed/events.jsonl"
        raw = self.e["result/cold/events.jsonl"]
        changed[3]["eventsSha256"] = r.sha(raw)
        with self.assertRaisesRegex(ValueError, "invocation"):
            r.client({**self.e, path: raw}, changed)

    def test_mapped_caller(self):
        key = (
            "iteration/state/guest/my-api/out/"
            + r.load(self.e["result/edited/stdout"])["runId"]
            + "/source/tests/caller.rt"
        )
        with self.assertRaisesRegex(ValueError, "source assembly"):
            r.generator(
                {**self.files, key: self.files[key] + b" "}, self.e, self.admission, self.tx
            )

    def test_graph(self):
        raw = self.e["result/changed-graph/program.json"]
        summary = r.load(self.e["result/changed/window.json"])["graph"]
        changed = raw.replace(b"RattlePublish", b"OtherPublish")
        self.assertNotEqual(changed, raw)
        with self.assertRaisesRegex(ValueError, "foreign graph"):
            r.graph(changed, {**summary, "sha256": r.sha(changed)})

    def examine(self, *, events=None, raw=None, library=None):
        data = self.e if raw is None else {**self.e, "result/changed/spawns.json": raw}
        r.execute(
            data,
            "changed",
            events or self.events,
            self.generated["changed"],
            self.runtime,
            self.tx,
            library or self.library,
        )

    def test_cache_hit_and_compiler(self):
        raw = self.e["result/changed/spawns.json"]
        for original, replacement in (
            (b'"cacheHit": false', b'"cacheHit": true'),
            (r.RATTLE.encode(), b"0" * 64),
        ):
            altered = raw.replace(original, replacement, 1)
            self.assertNotEqual(altered, raw)
            with self.assertRaises(ValueError):
                self.examine(raw=altered)

    def test_other_runtime(self):
        library = copy.deepcopy(self.library)
        library[r.LIBRARY + ".rtb"]["primary"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "foreign warm runtime"):
            self.examine(library=library)

    def test_wrong_publication(self):
        events = {**self.events, "changed": (self.events["changed"][0], self.events["cold"][1])}
        with self.assertRaisesRegex(ValueError, "publication mismatch"):
            self.examine(events=events)

    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            r.load(b'{"exit": 0, "exit": 1}')


if __name__ == "__main__":
    unittest.main(verbosity=2)
