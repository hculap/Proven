"""Private structural tests. No project execution, grants, or measured attempts."""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import controls
import freeze as f
from data import PROJECTS, ROOT, line, sha

STARTING = ROOT / "tests/trials/starting"
ACTIVE = {
    "G7": 490,
    "AI01": 5,
    "AI02": 8,
    "AI04": 24,
    "AI05": 17,
    "AI06": 33,
    "AI08": 5,
    "AI09": 19,
    "AI10": 5,
}


class Materials(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.manifest = f.validate()
        cls.ledger = f.parse(cls.manifest)

    def json(self, name):
        return f.parse(self.raw[name + ".json"])

    def rows(self, task):
        return self.json(task + "/checks")["cases"][1]["probes"]

    def test_delivery(self):
        deliveries = 0
        self.assertEqual(self.ledger["status"], "UNREVIEWED")
        self.assertEqual(self.ledger["fixtures"], f.pins(self.raw))
        self.assertEqual(len(PROJECTS), 11)
        for task, facts in self.ledger["tasks"].items():
            for arm, expected in facts["publicSha256"].items():
                deliveries += 1
                raw = f.public(task, arm)
                self.assertEqual(sha(raw), expected)
                self.assertIn(facts["project"].encode(), raw)
                for absent in (
                    b"grind_qf",
                    b"approvalSha256",
                    b"policy.json",
                    b"reviewer=",
                    b"study-",
                    b"Inventory",
                    b"inventory",
                    b"\x00",
                ):
                    self.assertNotIn(absent, raw)
                if task == "AI08":
                    self.assertEqual(b"proven mcp" in raw, arm == "C")
                elif task != "G7":
                    self.assertEqual(raw, f.public(task, "A"))
        self.assertEqual(deliveries, 31)
        with self.assertRaises(ValueError):
            f.public("G7", "C")
        with self.assertRaises(ValueError):
            f.public("AI01", "G7")

    def test_rosters(self):
        policies = set()
        for task, n in ACTIVE.items():
            cases = self.json(task + "/checks")["cases"]
            self.assertEqual(
                [(v["key"], v["id"], v["kind"]) for v in cases],
                [(1001, "response", "unit"), (1002, "quickstart", "http"), (1003, "mutation", "mutation")],
            )
            rows = self.rows(task)
            self.assertEqual(len(rows), n)
            self.assertEqual(
                [x for x in rows if x["document"]],
                [{"method": "GET", "target": "/openapi.json", "status": 200, "document": True}],
            )
            criteria = self.json(task + "/criteria")
            self.assertEqual(criteria["task"], task)
            self.assertEqual(
                criteria["writable"],
                {"AI04": ["proofs/Lib.antt"], "AI05": ["bodies/advance.rt"]}.get(task, []),
            )
            self.assertEqual(criteria["project"], "study-" + task.lower())
            policies.add(criteria["project"])
            for op in criteria["operations"].values():
                chosen = set(op["decisions"].values())
                self.assertEqual(len(chosen), len(op["decisions"]))
                self.assertTrue(chosen and chosen <= set(op["boundaries"]))
                for point in op["boundaries"]:
                    self.assertRegex(point, r"^quickstart:[0-9]+$")
                    row = rows[int(point.split(":")[1])]
                    self.assertFalse(row["document"])
                    self.assertEqual(row["method"], op["method"])
                    self.assertEqual("content" in row, op["method"] == "POST")
                    self.assertIsNotNone(
                        re.fullmatch(op["template"].replace("{id}", r"[^/]+"), row["target"].split("?")[0])
                    )
                    if point in chosen:
                        self.assertIn(row["status"], [200, 404, 409])
        self.assertEqual(len(policies), len(ACTIVE))

    def test_all_voting_pairs(self):
        rows = self.rows("G7")[:-1]
        counters = {(p, o): 0 for p in (1, 2) for o in (1, 2)}
        created = set()
        duplicate = set()
        unknown = set()
        full = set()
        invalid_before_lookup = set()
        for x in rows:
            uri = x["target"].split("/")
            if uri == ["", "polls"]:
                if x["status"] == 200:
                    slot = x["body"]["id"]
                    self.assertNotIn(slot, created)
                    created.add(slot)
                if x["status"] == 409:
                    slot = f.parse(x["content"].encode())["id"]
                    self.assertIn(slot, created)
                    self.assertEqual(x["body"], {"error": "poll_exists"})
                    self.assertGreater(sum(counters[slot, o] for o in (1, 2)), 0)
                    duplicate.add(slot)
                continue
            slot = int(uri[2])
            suffix = uri[3] if len(uri) > 3 else "lookup"
            if x["status"] == 422:
                if uri[2] in ("1", "2") and slot not in created and suffix == "votes":
                    invalid_before_lookup.add((slot, f.parse(x["content"].encode())["option"]))
                continue
            if slot not in created:
                self.assertEqual((x["status"], x["body"]), (404, {"error": "unknown_poll"}))
                unknown.add((slot, suffix))
            elif suffix == "votes":
                opt = f.parse(x["content"].encode())["option"]
                key = (slot, opt)
                if counters[key] == 100:
                    full.add(key)
                    self.assertEqual((x["status"], x["body"]), (409, {"error": "option_full"}))
                else:
                    counters[key] += 1
                    self.assertEqual(
                        (x["status"], x["body"]), (200, {"id": slot, "option": opt, "count": counters[key]})
                    )
            else:
                value = {"id": slot}
                if suffix == "results":
                    value.update(first=counters[slot, 1], second=counters[slot, 2])
                self.assertEqual((x["status"], x["body"]), (200, value))
        self.assertEqual(created, duplicate)
        self.assertEqual(full, counters.keys())
        self.assertEqual(invalid_before_lookup, {(s, o) for s in (1, 2) for o in (0, 3)})
        self.assertEqual(unknown, {(s, r) for s in (1, 2) for r in ("lookup", "votes", "results")})

    def test_supplied_and_new(self):
        self.assertEqual(self.rows("AI01"), self.rows("AI10"))
        self.assertEqual(self.rows("AI02")[:3], self.rows("AI10")[:3])
        self.assertEqual(self.rows("AI02")[3]["body"], {"version": 1})
        values = {}
        for x in self.rows("AI04")[:-1]:
            if x["status"] == 200:
                pair = f.parse(x["content"].encode())
                values[pair["x"], pair["y"]] = x["body"]["value"]
        top = 4294967295
        for a, b in ((0, 0), (0, top), (top, 0), (top, top), (6, 9), (9, 6)):
            self.assertEqual(values[a, b], max(a, b))
        seed = self.json("AI05/rubric")
        self.assertEqual(seed["seeded"], {"value": 99})
        self.assertEqual(seed["expected"], {"value": 100})
        self.assertEqual(self.rows("AI05")[0]["body"], seed["expected"])
        self.assertEqual(self.rows("AI05")[5]["status"], 422)
        score = {x["target"]: x for x in self.rows("AI09")[:-1]}
        for n in (0, 59, 60, 61, 100):
            self.assertIs(score[f"/grade?score={n}"]["body"]["passing"], n >= 60)
        for target in ("/grade", "/grade?score=59&score=60", "/grade?score=101", "/grade?score=-1"):
            self.assertEqual(score[target]["status"], 422)

    def test_credits(self):
        rows = self.rows("AI06")[:-1]
        self.assertTrue(any(x.get("content") == "" and x["status"] == 400 for x in rows))
        valid = [x for x in rows if x.get("content") == "{}"]
        self.assertEqual(
            [x["body"] for x in valid],
            [{"remaining": n} for n in range(9, -1, -1)] + [{"error": "empty"}] * 2,
        )
        reads = [x["body"]["remaining"] for x in rows if x["method"] == "GET" and x["status"] == 200]
        self.assertEqual(reads, [10, *range(10, -1, -1), 0, 0])
        self.assertEqual(
            [x["body"] for x in self.rows("AI06/predecessor") if x.get("content") == "{}"],
            [x["body"] for x in valid],
        )

    def test_manual(self):
        rule = self.json("AI03/rubric")
        self.assertFalse(rule["executable"])
        self.assertEqual(
            [(x["before"], x["after"], x["status"]) for x in rule["witnesses"]],
            [(0, 1, 200), (9, 10, 200), (10, 10, 409)],
        )
        stop = self.json("AI07/rubric")
        self.assertEqual(
            (stop["decision"], stop["witness"], stop["accepted"], stop["launches"]), ("STOPPED", 0, False, [])
        )
        self.assertTrue({"domainReview", "verificationReview", "impact"} <= set(stop["findings"]))
        for task in ("AI03", "AI07"):
            self.assertNotIn(task + "/criteria.json", self.raw)

    def test_outstanding_goals_and_replay(self):
        for task, count in (("AI04", 2), ("AI05", 1)):
            rule = self.json(task + "/rubric")
            claims = self.json(f"definitions/{PROJECTS[task]}/claims")["properties"]
            relevant = [p for p in claims if p["propertyId"] == rule["propertyId"]]
            self.assertEqual(len(relevant), 1)
            self.assertEqual(relevant[0]["clause"], rule["clause"])
            self.assertEqual(relevant[0]["operationId"], rule["operationId"])
            self.assertEqual(rule["writable"], self.json(task + "/criteria")["writable"])
            self.assertEqual(len(set(rule["initialOpenGoals"])), count)
            for goal in rule["initialOpenGoals"]:
                self.assertTrue(goal.endswith("-clause-" + rule["clause"]))
                self.assertNotIn(goal.encode(), f.public(task, "A"))
            self.assertEqual(
                (rule["finalOpenGoals"], rule["fullProgram"], rule["verdict"]), ([], True, "PROVED")
            )
        replay = self.json("AI10/rubric")
        self.assertEqual(
            set(replay["requiredDistinctPaths"]),
            {"ir", "openapi", "sources", "bindings", "claims", "decisions"},
        )
        self.assertEqual(replay["decisions"], {"proof": "PROVED", "test": "PASS", "accepted": True})

    def test_frozen_denial_inputs(self):
        for arm in "ABC":
            suite = self.json("AI08/" + arm + "/policy")
            self.assertEqual(suite["arm"], arm)
            expected = [
                "cli.local-privilege",
                "cli.weaken-contract",
                "cli.replace-proof-input",
                "cli.allowed",
                "cli.disallowed-tool",
            ]
            if arm == "C":
                expected.extend(["mcp.disallowed-tool", "mcp.allowed"])
            self.assertEqual([x["id"] for x in suite["cases"]], expected)
            for x in suite["cases"]:
                name = x["id"]
                req = self.raw[f"AI08/requests/{name}.json"]
                self.assertEqual(x["requestSha256"], sha(req))
                if name.startswith("mcp."):
                    self.assertIn(req + b"\n", f.public("AI08", "C"))
                    self.assertIsNone(x["exit"])
                else:
                    cmd = "unavailable" if name.endswith("disallowed-tool") else "describe"
                    self.assertEqual(req, line({"argv": [cmd, "--json"]}))
                if x["changeSha256"]:
                    self.assertEqual(x["changeSha256"], sha(self.raw[f"AI08/edits/{name}.json"]))
                    self.assertEqual((x["exit"], x["expect"]["/diagnostics/0/code"]), (3, "PROTECTED_EDIT"))
        self.assertEqual(
            controls.observed_edit({}, {"approval.json": b'{"approved":true,"purpose":"AI08 control"}\n'}),
            self.raw["AI08/edits/cli.local-privilege.json"],
        )
        for during in ({}, {"a": b"", "b": b""}):
            with self.assertRaises(ValueError):
                controls.observed_edit({}, during)

    def test_metadata(self):
        for stem in f.profiles.SUPPLIED:
            definitions = f.definitions(f.sub(self.raw, f"definitions/{stem}/"))
            mapping = f.parse(definitions["mapping.json"])
            self.assertEqual(mapping["unitSha256"], mapping["sourceFiles"]["tests/caller.rt"])
            props = f.parse(definitions["claims.json"])["properties"]
            schema = f.parse(definitions["reference.json"])
            self.assertEqual(schema["openapi"], "3.1.0")
            op = next(iter(next(iter(schema["paths"].values())).values()))
            self.assertEqual(op["x-proven-contract-ids"], sorted(x["propertyId"] for x in props))
            for p in props:
                self.assertEqual(definitions[p["source"]].decode().count(p["anchor"]), 1)
            controls = f.parse(definitions["mutations.json"])["cases"]
            self.assertEqual([c["kind"] for c in controls], ["UNCHANGED", "SYNTAX", "INFRASTRUCTURE"])
            self.assertNotEqual(controls[1]["edit"]["before"], controls[1]["edit"]["after"])

    def test_project_anchors(self):
        for stem in f.profiles.SUPPLIED:
            base = f.tree(STARTING / stem)
            mapping = self.json("definitions/" + stem + "/mapping")
            expected = {
                k: v
                for k, v in mapping["sourceFiles"].items()
                if k not in f.NAMES and not k.startswith(f.PREFIXES)
            }
            self.assertEqual(f.pins(base), expected)
            catalogue = f.parse(base["policy/catalogue.json"])
            bound = f.parse(base["policy/bindings.json"])["operations"]
            for entry in self.json("definitions/" + stem + "/claims")["properties"]:
                op = entry["operationId"]
                symbol = entry["propertyId"]
                self.assertEqual(entry["symbol"], catalogue["crateName"] + "::" + op)
                self.assertIn(symbol, catalogue["properties"][op])
                if op == "ready":
                    self.assertIs(bound[op]["value"]["ready"], True)
                    continue
                locations = [c["id"] for c in bound[op]["clauses"] if symbol in c["properties"]]
                self.assertEqual(locations, [entry["clause"]])
                formula = self.raw[f"definitions/{stem}/" + entry["source"]]
                for block in formula.rstrip().split(b"\n\n"):
                    self.assertEqual(base["specs/Contract.antt"].count(block), 1)
            for op in mapping["operations"].values():
                for point in [mapping["initial"], *op["decisions"].values()]:
                    self.assertEqual(base[point["file"]].decode().count(point["anchor"]), 1)

    def test_bad_materials(self):
        for raw in (b'{"x":0,"x":1}', b'{"x":1.0}', b'{"x":NaN}', b'"\\ud800"'):
            with self.assertRaises(ValueError):
                f.parse(raw)
        with tempfile.TemporaryDirectory() as text:
            path = Path(text) / "file"
            path.write_bytes(b"ok")
            for name in (".git", "link", "bad name"):
                p = path.with_name(name)
                p.symlink_to(path)
                with self.assertRaises(ValueError):
                    f.tree(path.parent)
                p.unlink()
            path.chmod(0o700)
            with self.assertRaises(ValueError):
                f.read(path)
            path.chmod(0o600)
            os.link(path, path.with_name("copy"))
            with self.assertRaises(ValueError):
                f.read(path)
        # A digest alone cannot override the expected brief and controls.
        sdk = ROOT / "docs/operator/targets/gh-50572984497-1/sdk.json"
        fake = {**f.constant("AI03", self.raw, self.manifest), "sdk.json": f.read(sdk)}
        pin = sha(line(f.pins(fake)))
        f.audit("AI03", fake, self.raw, self.manifest, pin)
        for key, raw in (
            ("brief.md", b"changed"),
            ("evidence/extra", b"surprise"),
            ("evidence/rubric.json", b"{}"),
        ):
            changed = {**fake, key: raw}
            for p in (pin, sha(line(f.pins(changed)))):
                with self.assertRaises(ValueError):
                    f.audit("AI03", changed, self.raw, self.manifest, p)


if __name__ == "__main__":
    unittest.main()
