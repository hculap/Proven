"""Queue commitment and transfer controls. No model or dispatch operations."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))

from toolchain.trials import admit_extension
from toolchain.trials import registration as reg
from toolchain.trials.channel import Refusal, decode, digest, identity


def read(name):
    return decode((ROOT / name).read_bytes())


class Registration(unittest.TestCase):
    def setUp(self):
        self.paper = read("docs/trials/frozen/r7b-benchmark.json")
        self.chart = self.paper["chart"]
        self.order = [row["id"] for row in self.chart["order"]]
        self.slots = {}
        self.pilots = {}
        self.record = {
            "format": "proven.study.pilots.v1",
            "decision": "VERIFIED",
            "sdkSha256": self.paper["protocol"]["fixed"]["sdk"],
            "reviewer": "codex-oas_tests",
            "observations": {},
        }
        for i, task in enumerate(reg.PILOTS):
            start = {
                "task": task,
                "trial": f"{100 + i:032x}",
                **{k: identity([task, k]) for k in reg.PINS},
            }
            ctl = "a" * 40
            self.pilots[task] = (ctl, start)
            self.record["observations"][task] = {
                "control": ctl,
                "trial": start["trial"],
                "cellSha256": identity(start),
                "authenticatedSha256": identity(["archived", task]),
                "run": 703871,
                "job": 824231 + i,
                "outcome": "OPEN_GOAL",
            }
        self.proof = (
            str(self.record["observations"]).encode()
            + b"\nobservationsSha256="
            + identity(self.record["observations"]).encode()
        )
        self.record["reviewSha256"] = digest(self.proof)
        for i, row in enumerate(self.chart["order"]):
            extra = {}
            if row["task"] in self.pilots:
                extra = self.pilots[row["task"]][1].copy()
            cfg = {
                **extra,
                "task": row["task"],
                "arm": row["arm"],
                "trial": f"{i:032x}",
                "source": self.paper["source"],
                "protocolSha256": self.chart["protocolSha256"],
            }
            self.slots[row["id"]] = cfg
            self.paper["cellDigests"][row["id"]] = identity(cfg)

    def batch(self, a, b):
        return {
            cfg["trial"]: copy.deepcopy(cfg)
            for key in self.order[a:b]
            for cfg in [self.slots[key]]
        }

    def test_controller_chart_projection_matches_real_historical_receipts(self):
        for name in ("r7b-benchmark", "r8-voting"):
            path = ROOT / f"docs/trials/frozen/{name}.json"
            doc = decode(path.read_bytes())
            self.assertEqual(reg.projection(doc), path.read_bytes())
            tree = reg.git("rev-parse", doc["source"] + "^{tree}").decode().strip()
            pin = doc["protocol"]["fixed"]["sdk"]
            self.assertEqual(
                reg.registered(doc, pin, tree),
                [row["id"] for row in doc["chart"]["order"]],
            )
            for bad in [
                doc | {"source": "f" * 40},
                doc | {"cellDigests": {}},
                doc | {"chart": {}},
                doc | {"chart": doc["chart"] | {"order": []}},
            ]:
                with self.assertRaises(Refusal):
                    reg.registered(bad, pin, tree)

    def test_immutable_chart_rejects_repeated_skipped_or_changed_cells(self):
        next_index = 0
        for first in range(0, 30, 3):
            batch = self.batch(first, first + 3)
            for bad in [
                self.batch(first + 2, first + 4),
                self.batch(0, first + 10),
                {},
            ]:
                with self.assertRaises(Refusal):
                    reg.consume(self.paper, self.order, next_index, bad, self.pilots)
            altered = copy.deepcopy(batch)
            next(iter(altered.values()))["client"] = {"pack": identity("changed")}
            with self.assertRaises(Refusal):
                reg.consume(self.paper, self.order, next_index, altered, self.pilots)
            next_index = reg.consume(
                self.paper, self.order, next_index, batch, self.pilots
            )
            with self.assertRaises(Refusal):
                reg.consume(self.paper, self.order, next_index, batch, self.pilots)
        self.assertEqual(next_index, 30)

    def test_pilots_must_be_independently_reviewed_and_match(self):
        pin = self.record["sdkSha256"]
        reg.reviewed_pilots(self.record, self.pilots, pin, self.proof)
        for field in ("job", "authenticatedSha256", "run"):
            bad = copy.deepcopy(self.record)
            a, b = bad["observations"].values()
            if field == "run":
                a[field] = 1
            else:
                a[field], b[field] = b[field], a[field]
            with self.assertRaises(Refusal):
                reg.reviewed_pilots(bad, self.pilots, pin, self.proof)
        for evidence in (self.proof.splitlines()[0], self.proof + b"\n" + self.proof):
            with self.assertRaises(Refusal):
                reg.reviewed_pilots(
                    self.record | {"reviewSha256": digest(evidence)},
                    self.pilots,
                    pin,
                    evidence,
                )
        for key in self.record["observations"]["AI05"]:
            bad = copy.deepcopy(self.record)
            bad["observations"]["AI05"][key] = 0 if key in {"job", "run"} else "f" * 64
            with self.assertRaises(Refusal):
                reg.reviewed_pilots(bad, self.pilots, pin, self.proof)
        for change in (
            {"reviewer": "self"},
            {"decision": "PENDING"},
            {"observations": {}},
            {"reviewSha256": "a" * 64},
        ):
            with self.assertRaises(Refusal):
                reg.reviewed_pilots(self.record | change, self.pilots, pin, self.proof)
        pilots = copy.deepcopy(self.pilots)
        pilots["AI04"][1]["scopeSha256"] = "c" * 64
        at = self.order.index("AI04-A")
        with self.assertRaises(Refusal):
            reg.consume(self.paper, self.order, at, self.batch(at, at + 1), pilots)

    def test_order_bound_to_a_single_earlier_publication(self):
        marker = ("e" * 40, {"format": reg.MARKER, "chart": self.paper})
        batch = ("c" * 40, {"format": "proven.trials.v1", "trials": self.batch(0, 1)})
        with patch.object(reg, "confirm", return_value=self.order):
            reg.ordered([marker, batch], {})
            other = (
                "b" * 40,
                {"format": "proven.trials.v1", "trials": {"id": {"task": "T13"}}},
            )
            with self.assertRaises(Refusal):
                reg.ordered([marker, batch, other], {})
            complete = [
                (str(i), {"format": "proven.trials.v1", "trials": self.batch(i, i + 3)})
                for i in range(0, 30, 3)
            ]
            pilots = [
                (
                    "d" * 40,
                    {
                        "format": "proven.trials.v1",
                        "trials": {
                            task: row[1] | {"exercise": "starter"}
                            for task, row in self.pilots.items()
                        },
                    },
                )
            ]
            reg.ordered([*pilots, marker, *complete, other], {})
            late = copy.deepcopy(complete)
            next(iter(late[-1][1]["trials"].values()))["trial"] = "d" * 32
            with self.assertRaises(Refusal):
                reg.ordered([*pilots, marker, *late], {})
            for rows in (
                [batch],
                [batch, marker],
                [marker, batch, marker],
                [marker, batch, batch],
            ):
                with self.assertRaises(Refusal):
                    reg.ordered(rows, {})

    def test_three_distinct_contexts_for_t13(self):
        review = read("docs/trials/r7-eligibility/review/review.json")
        admit_extension.roles(review)
        for a, b in (
            ("domainOwner", "executionReviewer"),
            ("domainOwner", "verificationReviewer"),
            ("verificationReviewer", "executionReviewer"),
        ):
            bad = copy.deepcopy(review)
            bad[b]["reviewer"] = bad[a]["reviewer"].upper()
            with self.assertRaises(Refusal):
                admit_extension.roles(bad)

    def test_batch_compares_unselected_cells_and_full_schedule_identity(self):
        from toolchain.trials import campaign, enrollment

        doc = {k: self.paper[k] for k in ("source", "group", "chart", "protocol")}
        doc.update(cells=self.slots, createdAtNs=12)
        marker = ("3" * 40, {"format": reg.MARKER, "chart": reg.projected(doc)})
        with patch.object(enrollment, "sequence", return_value=[marker]):
            campaign.match_registration(doc, "3" * 40)
            with self.assertRaises(Refusal):
                campaign.match_registration(doc | {"createdAtNs": 13}, "3" * 40)
            changed = copy.deepcopy(doc)
            changed["cells"][self.order[-1]]["trial"] = "b" * 32
            with self.assertRaises(Refusal):
                campaign.match_registration(changed, "3" * 40)


if __name__ == "__main__":
    unittest.main()
