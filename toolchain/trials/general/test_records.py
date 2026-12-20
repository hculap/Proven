"""Parser and rejection tests. No granted scope, reviewer approval or verifier result is simulated."""

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bindings
import session
import subject
from sealed import Rejection, digest, encode, parse, pins, sub, write
from test_offline import controls, edited, freeze, stage

TRAINING = ("skills/", ".agents/skills/", ".claude/skills/")


def data_only(inputs, header, arm="A"):
    # The fixture has a refusal only. No authority, production profile, SDK
    # execution or measured session can be inferred from these parser inputs.
    raw, pin = header
    actual = sub(inputs, "base/")
    visible = {k: v.decode() for k, v in actual.items() if arm != "A" or not k.startswith(TRAINING)}
    config = {
        "task": "AI08",
        "arm": arm,
        "trial": "b" * 32,
        "project": "sample",
        "source": "1" * 40,
        "freezeSha256": pin,
        "sdk": parse(inputs["sdk.json"]),
        "profile": "parser-only",
        "client": {"format": "parser-only"},
        "budget": {"activeSeconds": 1, "iterations": 1, "toolCalls": 1},
    }
    clock = {
        "ordinal": 1,
        "operation": "check",
        "iterations": 1,
        "elapsedNs": 1,
        "request": digest(b"denied"),
    }
    response = {
        "layer": "model-boundary",
        "answer": {"code": 3, "stdout": "", "stderr": "fixture refusal"},
    }
    event = {**clock, "layer": "model-boundary", "exit": 3, "response": digest(encode(response))}
    start = parse(raw["freeze.json"])["frozenAtNs"] + 1
    end = {
        "trial": config["trial"],
        "observations": [event],
        "state": "submitted",
        "end": start + 2,
        "elapsedNs": 2,
        "source": digest(encode(visible)),
    }
    submission = {"finish": "submitted", "files": visible, "record": digest(encode(end))}
    receipt = {"recorded": digest(encode(submission)), "attempted": 1, "iterations": 1}
    controller = {
        "operatorOpenedNs": start - 1,
        "trial": config["trial"],
        "controller": config["source"],
        "harness": config["client"],
        "humanInterventions": 0,
        "queueAndInstallNs": 0,
        "permissionProbe": {"role": "parser-only"},
        "sdk": digest(encode(config["sdk"])),
        "workspace": pins({k: v.encode() for k, v in visible.items()}),
    }
    records = {
        "config.json": config,
        "start.json": {"start": start, "deadline": start + 10**9},
        "end.json": end,
        "submission.json": submission,
        "receipt.json": receipt,
        "controller.json": controller,
        "probe.json": controller["permissionProbe"],
        "process.json": {"state": "submitted", "returncode": 0, "turnFailed": False},
        "initial.json": visible,
        "ready.json": {"time": start - 1, "ready": digest(encode(config)), "job": "parser-only"},
        "observation-0001/clock.json": clock,
        "observation-0001/local-refusal.json": response,
        "observation-0001/denied.json": {"refusal": "model-boundary", "meter": clock},
    }
    return {
        **{k: encode(v) for k, v in records.items()},
        "prompt.txt": b"parser fixture only",
        "changes.patch": b"",
    }


class Inert(unittest.TestCase):
    def setUp(self):
        self.raw = controls()
        self.header = freeze(self.raw)
        self.package = data_only(self.raw, self.header)

    def decode(self, records):
        packet = {k: records[k] for k in session.RECEIPTS}
        pin = digest(encode(pins(packet)))
        frozen = parse(self.header[0]["freeze.json"])
        return session.submit(packet, frozen, self.raw, parse(packet["end.json"])["source"], pin)

    def test_require_prior_and_restore_training_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "records"
            write(root, self.package)
            packet, result = session.collect(root)
            self.assertEqual(set(packet), set(session.RECEIPTS))
            self.assertIsNone(result["grant"])
            actual, logs = self.decode(packet)
            self.assertEqual(actual, sub(self.raw, "base/"))
            self.assertEqual(
                logs["restored"], pins({k: v for k, v in actual.items() if k.startswith(TRAINING)})
            )
            self.assertEqual([logs["attempted"], logs["iterations"]], [1, 1])
            self.assertEqual(logs["measurementSha256"], result["measurementSha256"])
            self.assertEqual(logs["source"], result["sourceSha256"])
            with self.assertRaises(Rejection):
                subject.proposal(
                    *self.header,
                    "project",
                    time.time_ns(),
                    measurement=packet,
                    measurement_pin=result["measurementSha256"],
                    source_pin=result["sourceSha256"],
                )
        data = data_only(self.raw, self.header, arm="B")
        self.assertEqual(self.decode(data)[1]["restored"], {})
        with self.assertRaises(Rejection):
            self.decode(edited(data, "config.json", lambda obj: obj.update(arm="A")))

    def test_safeguards_for_external_records(self):
        for key, edit in [
            ("controller.json", lambda x: x.update(humanInterventions=1)),
            ("controller.json", lambda x: x.update(workspace={})),
            ("initial.json", lambda x: x.update(added="changed")),
            ("process.json", lambda x: x.update(state="timeout")),
            ("ready.json", lambda x: x.update(ready="0" * 64)),
            ("observation-0001/clock.json", lambda x: x.update(iterations=0)),
            ("observation-0001/local-refusal.json", lambda x: x["answer"].update(code=0)),
            ("observation-0001/denied.json", lambda x: x.update(refusal="other")),
        ]:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "changed"
                write(root, edited(self.package, key, edit))
                with self.assertRaises(Rejection):
                    session.collect(root)
        for key, edit in [
            ("start.json", lambda x: x.update(deadline=x["deadline"] + 1)),
            ("receipt.json", lambda x: x.update(iterations=0)),
            ("receipt.json", lambda x: x.update(recorded="0" * 64)),
            ("config.json", lambda x: x.update(freezeSha256="0" * 64)),
            ("config.json", lambda x: x.update(trial="0" * 32)),
            ("config.json", lambda x: x.update(source="bad-controller")),
            ("config.json", lambda x: x["budget"].update(iterations=0)),
            ("end.json", lambda x: x.update(state="interrupted")),
            ("end.json", lambda x: x["observations"][0].update(iterations=0)),
            ("end.json", lambda x: x.update(source="0" * 64)),
        ]:
            with self.subTest(key=key), self.assertRaises(Rejection):
                self.decode(edited(self.package, key, edit))

    def test_bounded_slots(self):
        for edits in [[], ["bodies/elsewhere.rt"], ["bodies/abc.rt", "bodies/def.rt"]]:
            wrong = edited(
                self.raw,
                "criteria.json",
                lambda x, edits=edits: x.update(task="AI05", writable=edits),
            )
            with self.subTest(edits=edits), self.assertRaises(Rejection):
                stage(freeze(wrong))
        shifted = edited(
            self.raw,
            "definitions/mapping.json",
            lambda m: m["operations"]["hello"].update(operationId="incorrect"),
        )
        with self.assertRaises(Rejection):
            stage(freeze(shifted))

    def test_preserve_old_binding(self):
        previous = sub(self.raw, "definitions/")
        baseline = sub(self.raw, "base/")
        bindings.preserve_definitions(previous, previous, baseline)
        row = parse(previous["claims.json"])["properties"][0]
        changed = {
            **previous,
            row["source"]: previous[row["source"]].replace(b"record {", b"record altered {"),
        }
        with self.assertRaises(Rejection):
            bindings.preserve_definitions(previous, changed, baseline)
        with self.assertRaises(Rejection):
            bindings.preserve_definitions(previous, previous, {**baseline, "file.txt": b"changed"})


if __name__ == "__main__":
    unittest.main()
