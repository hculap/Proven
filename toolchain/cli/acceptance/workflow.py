"""T12 observer. Use the same CLI and actual verifier in every workflow."""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from attachment import retain
from capture import (
    copy,
    decode,
    digest,
    direct,
    external_validator,
    identifier,
    invoke,
    key,
    read,
    require,
    save,
    sha,
    snapshot,
)
from expectations import (
    SOURCES,
    cli_inventory,
    controls,
    observed,
    preserve_rule_inputs,
    substitutions,
    truncation,
    union,
)
from pilots import Pilot, replace_file, replace_json

NS = 1_000_000_000
MS = 1_000_000


def epoch_ns(stamp):
    # Keep all nine fractional digits, including at strict interval boundaries.
    require(
        re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z", stamp),
        "invalid launch timestamp",
    )
    second = datetime.fromisoformat(stamp[:19]).replace(tzinfo=UTC)
    return int(second.timestamp()) * NS + int(stamp[20:29])


def build_pins(link):
    return sha(link.parent / "request.json"), sha(link / "engine.json")


def proof_window(view, state, event, link, pins):
    """Measure only the successful publication authenticated by the positive pilot."""
    require(build_pins(link) == pins, "positive build records changed after verification")
    proof = state["proof"]
    request = read(link.parent / "request.json")
    engine = read(link / "engine.json")
    program = engine["program"]
    require(
        type(event["status"]) is int
        and event["status"] == 0
        and event["argv"][1:3] == ["prove", "--strict"]
        and ("--json" in event["argv"]) == (view == "json")
        and state["runId"] == link.parent.parent.name == request["runId"]
        and state["revision"] == request["revision"]
        and proof["status"] == "PROVED"
        and proof["directory"] == "build"
        and proof["name"] == request["name"]
        and engine["kind"] == "BUILT"
        and program["invocation"]["status"] == "SUCCESS"
        and program["target"] == "//app:" + proof["name"]
        and program["archivedSha256"] == proof["identity"],
        "positive proof and program identities disagree",
    )
    start, finish = event["startNs"], event["finishNs"]
    began, elapsed = state["started"], proof["elapsedMs"]
    require(
        all(type(n) is int and n > 0 for n in (start, finish, began, elapsed))
        and elapsed * MS <= finish - start,
        "invalid proof duration",
    )
    # Engine UTC timestamps and state.started share an epoch. The controller's
    # monotonic clock bounds durations only. Never sort or take absolute offsets.
    windows = {}
    previous = 0
    for label, owner, name in (
        ("graph", "program", "program-graph.metrics.json"),
        ("upstream", "upstream", "upstream/upstream.metrics.json"),
        ("program", "program", "program/launch.metrics.json"),
    ):
        raw = direct(link / name).read_bytes()
        require(digest(raw) == engine[owner]["logs"][name], "unbound " + name)
        metric = decode(raw)
        first = epoch_ns(metric["start"]) - began * MS
        last = epoch_ns(metric["end"]) - began * MS
        duration = metric["elapsedSeconds"]
        require(
            metric["timeout"] is False
            and type(metric["exitCode"]) is int
            and metric["exitCode"] == 0
            and previous < first < last < finish - start
            and type(duration) in (int, float)
            and duration > 0
            and abs(last - first - duration * NS) < 10 * MS,
            "inconsistent or unsuccessful " + name,
        )
        windows[label] = [first, last]
        previous = last
    require(previous - windows["graph"][0] < (elapsed + 1) * MS, "launch span exceeds proof")
    return {
        "view": view,
        "runId": state["runId"],
        "revision": state["revision"],
        "sourceId": state["sourceId"],
        "inputSha256": proof["inputSha256"],
        "invocation": program["invocation"]["invocationId"],
        "startedMs": began,
        "proofMs": elapsed,
        "startNs": start,
        "finishNs": finish,
        "offsetNs": windows,
    }


def timeout_calibration(samples):
    """Choose one whole-second deadline strictly inside both final launches."""
    try:
        text, js = [proof_window(*sample) for sample in samples]
        require(
            [text["view"], js["view"]] == ["text", "json"]
            and all(text[k] == js[k] for k in ("revision", "sourceId", "inputSha256"))
            and all(text[k] != js[k] for k in ("runId", "invocation"))
            and text["finishNs"] < js["startNs"]
            and text["startedMs"] < js["startedMs"],
            "incomparable positive proofs",
        )
        # Each run starts after the controller launches its command and before
        # the proof timer begins. Allow for the millisecond epoch truncation.
        gap = (js["startedMs"] - text["startedMs"]) * MS
        require(
            js["startNs"] - text["finishNs"] + (text["proofMs"] - 1) * MS
            < gap
            < js["finishNs"] - text["startNs"] - (js["proofMs"] - 1) * MS,
            "proof start clocks disagree",
        )
        left = max(s["offsetNs"]["program"][0] for s in (text, js))
        right = min(s["offsetNs"]["program"][1] for s in (text, js))
        seconds = (left + right + NS) // (2 * NS)
        require(
            left < seconds * NS < right,
            f"no whole second strictly inside both program launches ({left}, {right}) ns",
        )
        return {"proofs": [text, js], "intersectionNs": [left, right], "timeoutSeconds": seconds}
    except (OSError, ValueError, TypeError, IndexError, KeyError) as exc:
        raise ValueError(f"timeout calibration failed: {exc}") from exc


def identity():
    return "p-" + secrets.token_hex(16)


def location(pilot, event, prior):
    if event["stdout"].startswith("{"):
        entry = decode(event["stdout"])["data"].get("refusalRoot")
        if entry:
            return direct(pilot.app / key(entry), True)
    # The text renderer still needs an independent on-disk observation.
    paths = set(pilot.app.glob("out/*/out/*/report.json")) - prior
    require(len(paths) <= 1, "ambiguous new rejection artifacts")
    return next(iter(paths)).parent if paths else pilot.selected


def attach(pilot, event, prior, raw, *, ledger=None):
    destination = location(pilot, event, prior)
    require(destination.name == pilot.run_id, "different refusal subject")
    for field, name in (
        ("reportJson", "report.json"),
        ("reportMd", "report.md"),
        ("diagnostics", "diagnostics.jsonl"),
    ):
        path = direct(destination / name)
        event[field] = path.read_bytes().decode()
        copy(path, raw / name)
    external_validator("tests/report/validate.py", [destination], raw / "schema")
    if ledger is not None:
        # T11 bundles its own policy captures. T12 needs the named decision
        # here, before Pilot.branch removes the working or subset copy.
        pins = retain(pilot, destination, raw, event)
        prefix = "cli/commands/" + key(event["case"]) + "/"
        ledger.update({prefix + name: pin for name, pin in pins.items()})
    return destination


class Workflow:
    def __init__(self, op, profile):
        self.op = op
        self.inventory = cli_inventory()
        self.captured = {}
        self.report_files = {}
        self.observed = {}
        self.positives = {}
        self.proofs = []
        self.logs = op.records / "cli"
        self.ids = {view: identity() for view in ("text", "json")}
        binary = identifier(read(Path(op.template["bundle"]) / key(op.template["rules"]))["publication"])
        self.expected = controls(profile, op.root / "slot/project", self.ids, binary)
        preserve_rule_inputs(self.logs / "expectations.json", self.expected)
        self.stream = self.logs / "captures.jsonl"

    def failure(self, name, event, pilot):
        root = pilot.selected
        if name == "check.unknown":
            root = pilot.app / "out" / identifier(decode(event["stdout"])["runId"])
        c = next(k for k, v in SOURCES.items() if v == name)
        source = observed(root, event, c)
        logs = {}
        for name_, src in source["logs"].items():
            dst = self.logs / "observations" / name / key(name_)
            copy(src, dst)
            logs[name_] = dst
        self.observed[name] = {**source, "logs": logs}

    def command(self, pilot, name, view="json", *, trial=None):
        label = f"{name}.{view}"
        spec = self.inventory[label]
        require(label not in self.captured, "repeated frozen CLI case")
        command = substitutions(spec, self.expected)
        raw = self.logs / "commands" / label
        prior = set(pilot.app.glob("out/*/out/*/report.json"))
        if trial:
            event = trial(self.op, pilot, command, raw)
        else:
            server = (pilot.run_id, pilot.publication) if name == "dev.ok" else None
            event = invoke(pilot, command, raw, server=server)
        event["case"] = label
        if spec["argv"][1] == "report" and ("--strict" in spec["argv"] or name == "report.working"):
            attach(pilot, event, prior, raw, ledger=self.report_files)
        if name == "dev.ok":
            listener = read(raw / "listener.json")
            item = self.expected[view]
            require(
                listener["elf"] == item["elf"]
                and listener["port"] == item["port"]
                and listener["sha256"] == item["sha256"],
                "unexpected listener identity",
            )
        line = json.dumps(event, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
        with self.stream.open("ab") as out:
            out.write(line.encode())
        self.captured[label] = event["status"]
        if view == "json" and name in SOURCES.values():
            self.failure(name, event, pilot)
        return event

    def setup(self, pilot, name, *args):
        path = pilot.area / "setup" / name
        result = invoke(pilot, pilot.command(*args), path)
        require(
            result["status"] == 0 and decode(result["stdout"])["runId"] == pilot.run_id,
            f"unusable setup {pilot.name}/{name}",
        )
        return result

    def primary(self, view):
        pilot = Pilot(self.op, view, "normal", self.ids[view])
        with pilot.fresh():
            if view == "json":
                for spec in self.inventory.values():
                    if spec["scenario"].endswith((".help", ".only")):
                        self.command(pilot, spec["scenario"], spec["view"])
            self.command(pilot, "check.ok", view)
            pilot.reserve()
            event = self.command(pilot, "prove.ok", view)
            state = pilot.verify(proof=True)
            proof = state["proof"]
            link = pilot.area / "final/project/out" / pilot.run_id / "build/link"
            self.proofs.append((view, state, event, link, build_pins(pilot.selected / "build/link")))
            self.expected[view]["sha256"] = sha(pilot.selected / key(proof["executable"]))
            self.command(pilot, "dev.ok", view)
            if view == "json":
                self.command(pilot, "test.subset")
                subset = pilot.verify(proof=True)
                require(
                    subset["subset"] == "T04"
                    and not subset["verifiedTests"]
                    and list(subset["tests"]) == ["T04"]
                    and subset["tests"]["T04"]["passed"]
                    and not subset["tests"]["T04"]["complete"],
                    "the diagnostic suite must remain incomplete",
                )
                pilot.snapshot_as("subset")
            self.command(pilot, "test.ok", view)
            if view == "json":
                self.complete_after_subset(pilot, subset)
            self.command(pilot, "mutate.ok", view)
            self.command(pilot, "openapi.ok", view)
            self.command(pilot, "report.ok", view)
            strict = read(pilot.selected / "report.json")
            final = pilot.verify(proof=True)
            require(
                strict["run"]["scope"] == "STANDALONE"
                and strict["run"]["status"] == "PASS"
                and final["verifiedTests"]
                and final["verifiedMutations"]
                and not final["diagnostics"],
                f"failed {view} pilot. No protected PR result can use this pilot",
            )
            if view == "json":
                for name in (
                    "openapi.match",
                    "check.prefix",
                    "test.foreign",
                    "test.missing",
                    "test.conflict",
                    "report.missing",
                    "report.conflict",
                ):
                    self.command(pilot, name)
        self.positives[view] = pilot

    def complete_after_subset(self, p, initial):
        """Check that the full suite was rerun on the same publication."""
        complete = p.verify(proof=True)
        folder = p.area / "subset/project/out" / p.run_id
        before = snapshot(folder / "subset")
        previous = read(p.selected / "subset/diagnostic.json")
        current = complete["tests"]
        require(
            complete["verifiedTests"]
            and complete["subset"] is None
            and complete["proof"] == initial["proof"]
            and complete["inputs"] == initial["inputs"]
            and previous == initial["tests"]
            and len(current) > len(previous)
            and all(row["passed"] and row["complete"] for row in current.values())
            and not set(previous["T04"]["evidence"]).intersection(current["T04"]["evidence"])
            and before
            and all(sha(p.selected / "subset" / key(path)) == h for path, h in before.items()),
            "a full test after the subset must keep and independently replace the diagnostic evidence",
        )
        save(
            self.logs / "after-subset.json",
            {
                "runId": p.run_id,
                "identity": initial["proof"]["identity"],
                "preserved": before,
                "diagnostic": previous["T04"],
                "rerun": current["T04"],
            },
        )

    def branch_cases(self, view):
        for name in ("check.invalid", "dev.stale", "openapi.edited", "report.mixed"):
            self.op.call(view + "-" + name, self.branch_case, view, name)
        if view == "json":
            p = self.positives[view]
            self.op.call("json-subset", self.subset, p)
            for name in ("report.working", "report.escape"):
                self.op.call(view + "-" + name, self.branch_case, view, name)

    def subset(self, p):
        with p.branch("subset"):
            self.command(p, "report.subset")

    def branch_case(self, view, name):
        p = self.positives[view]
        foreign = self.positives["text" if view == "json" else "json"]
        external = foreign.area / "final/project/out" / foreign.run_id
        with p.branch():
            if name == "check.invalid":
                path = p.app / "api.toml"
                replace_file(path, direct(path).read_bytes() + b"\n[unterminated\n")
            elif name == "dev.stale":
                replace_file(
                    p.selected / key(p.publication["executable"]),
                    direct(p.bundle / "checker/program").read_bytes(),
                )
            elif name == "openapi.edited":
                path = p.app / "out/openapi.json"
                other = read(path)
                other["info"]["title"] += " altered export"
                replace_json(path, other)
            elif name == "report.escape":
                path = p.selected / "report.md"
                direct(path).unlink()
                path.symlink_to(p.app / "api.toml")
            elif name == "report.mixed":
                path = p.selected / "state.json"
                altered = read(path)
                altered["tests"]["T04"] = read(external / "state.json")["tests"]["T04"]
                replace_json(path, altered)
            self.command(p, name, view)

    def reviewed_cases(self, view, trial):
        for role, name in (
            ("open", "prove.open"),
            ("failed", "test.failed"),
            ("survived", "mutate.survived"),
        ):
            self.op.call(view + "-" + role, self.negative_run, view, trial, role, name)
        if view == "text":
            return
        for role, name in (
            ("unproved", "mutate.unproved"),
            ("unknown", "check.unknown"),
            ("timeout", "prove.timeout"),
        ):
            self.op.call("json-" + role, self.additional_case, trial, role, name)
        self.op.call("json-truncation", self.truncated)

    def negative_run(self, view, trial, role, name):
        p = Pilot(self.op, f"{view}-{role}", role, self.ids[view])
        with p.fresh():
            p.reserve()
            if role != "open":
                self.setup(p, "prove", "prove", "--strict")
                p.verify(proof=True)
                if role == "survived":
                    self.setup(p, "test", "test", "--run-id", p.run_id)
                    require(p.verify(proof=True)["verifiedTests"], "survival trial needs all tests")
            self.command(p, name, view, trial=trial if view == "json" and role != "failed" else None)
            if role == "failed":
                log = direct(p.selected / "tests/unit/link/tests/launch.log").read_text()
                require("negative_control" in log, "missing deliberately failing additional Rattle test")

    def additional_case(self, trial, role, name):
        timeout = None
        if role == "timeout":
            calibration = timeout_calibration(self.proofs)
            save(self.logs / "timeout-calibration.json", calibration)
            timeout = calibration["timeoutSeconds"]
        p = Pilot(self.op, "json-" + role, role, self.ids["json"], timeout)
        with p.fresh():
            p.reserve()
            if role == "unproved":
                self.setup(p, "unpublished", "openapi")
            self.command(p, name, trial=trial if role == "timeout" else None)
            if role == "timeout":
                metrics = [read(path) for path in (p.selected / "build/link").rglob("*.metrics.json")]
                require(
                    any(m["timeout"] and m["exitCode"] == 124 for m in metrics),
                    "a real in-flight tool timeout is required",
                )
            if role == "unknown":
                log = direct(p.selected / "check/link/dev/0/launch.log").read_text()
                require(
                    "nothing named `missing_name` is in scope" in log,
                    "missing unrecognized verifier output",
                )

    def truncated(self):
        p = Pilot(self.op, "json-truncation", "truncation", self.ids["json"])
        with p.fresh():
            p.reserve()
            event = invoke(p, p.command("check", "--only", "fragile_"), p.area / "setup/truncated")
            require(event["status"] == 4, "missing pinned recovery")
            self.expected["unions"]["truncation"] = truncation(p, event)
            save(p.area / "prior.json", self.expected["unions"]["truncation"])
            self.command(p, "truncation")

    def simultaneous(self):
        for spec in self.inventory.values():
            name = spec["scenario"]
            if not name.startswith("priority."):
                continue
            self.op.call(name, self.priority, name, spec)

    def priority(self, name, spec):
        p = Pilot(self.op, name, "priority", self.ids["json"])
        with p.fresh():
            p.reserve()
            self.setup(p, "unpublished", "openapi")
            prior, comparison = union(spec, self.observed)
            self.expected["unions"][name] = comparison
            save(p.area / "prior.json", comparison)
            p.inject(prior)
            self.command(p, name)

    def verify(self):
        require(set(self.captured) == self.inventory.keys(), "frozen workflow case omitted")
        controller = self.logs / "controller.json"
        save(controller, self.expected)
        result = external_validator(
            "tests/cli/transcripts.py", [controller, self.stream], self.logs / "verified"
        )
        return {
            "controllerSha256": sha(controller),
            "capturesSha256": sha(self.stream),
            "verification": decode(result),
        }
