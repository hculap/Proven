"""T11 policy captures. Every change, cause and command is fixed before preflight."""

from __future__ import annotations

import copy as clone
import hashlib
import json
from pathlib import Path

from capture import (
    compact,
    copy,
    decode,
    digest,
    direct,
    external_validator,
    identifier,
    invoke,
    key,
    put,
    read,
    require,
    save,
    sha,
    snapshot,
    verified_review,
)
from expectations import TRIALS, observed, planned_cause, policy_inventory
from pilots import Pilot, copy_tree
from tamper import inject, physical
from workflow import attach, identity

# Exact serialization order for a retained operator diagnostic when there is
# no underlying compiler stream. This is measured before the report command.
DIAG_ORDER = (
    "phase",
    "code",
    "severity",
    "operationId",
    "propertyId",
    "goal",
    "sourceSpan",
    "generatedSpan",
    "facts",
    "message",
    "logRef",
    "suggestedAction",
    "expectedClause",
    "permittedEdits",
    "protectedDependencies",
    "exit",
)


def fixture_identity(name, baseline, case):
    record = {k: case[k] for k in ("runId", "commit", "changes")}
    record.update(case=name, baseline=baseline)
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def original_bundle(profile, folder):
    """Archive the actual successful run summary and identities here.

    Complete application, raw logs, checker records and authority are
    retained with the workflow in the same external archive.
    """
    base = profile.area / "final/project/out" / profile.run_id
    report = read(base / "report.json")
    state = read(base / "state.json")
    require(
        report["run"]["status"] == "PASS"
        and state["verifiedMutations"]
        and state["verifiedTests"]
        and not state["diagnostics"],
        "baseline must pass before testing protection",
    )
    for path in [
        "report.json",
        "report.md",
        "inputs.json",
        "bindings.json",
        "openapi.json",
        "diagnostics.jsonl",
        "state.json",
        "build/link/engine.json",
        "bin/publication.json",
        state["proof"]["executable"],
        report["checks"]["checkerReceipt"],
        "mutations/observations.json",
        "tests/unit/link/engine.json",
    ]:
        copy(base / key(path), folder / path)
    copy(profile.area / "scope.json", folder / "pilot.json")
    return {
        "runId": profile.run_id,
        "commit": state["revision"],
        "policyCommit": profile.op.template["revision"],
        "files": snapshot(folder),
    }


def invocation(command, env):
    return compact({"argv": command["argv"], "envRunId": env}) + b"\n"


def review_change(p, folder):
    changes = {}
    if p.role == "open":
        name = "bodies/reserve.rt"
        old = Path(p.op.template["application"]) / name
        new = p.app / name
    elif p.role == "survived":
        name = key(read(p.bundle / p.plan["rules"])["mutations"])
        old = Path(p.op.template["bundle"]) / name
        new = p.bundle / name
    else:
        require(p.role == "timeout", "unknown reviewed case")
        before = clone.deepcopy(p.plan)
        before["timeoutSeconds"] = p.op.template["timeoutSeconds"]
        physical(folder, "authority.json", compact(before) + b"\n", direct(p.authority).read_bytes(), changes)
        return changes
    physical(folder, name, direct(old).read_bytes(), direct(new).read_bytes(), changes)
    return changes


def prior_log(folder, p, stage, event):
    if stage == "trial":
        copy(p.selected / "diagnostics.jsonl", folder / "failure.log")
    elif stage == "test":
        rows = decode(event["stdout"])["diagnostics"]
        transcript = "".join(
            json.dumps({k: item[k] for k in DIAG_ORDER}, separators=(",", ":"), ensure_ascii=False) + "\n"
            for item in rows
        )
        put(folder / "failure.log", transcript.encode())


def check_launches(raw, planned, event):
    if planned["stage"] == "trial":
        paths = [row["path"] for row in read(raw / "launches.json")]
        require(
            event["codeRuns"] > 0 and any(name.endswith("/bazel") for name in paths),
            "reviewed trial did not launch the verified build system",
        )
    else:
        require(event["codeRuns"] == 0, "unexpected child in a static, conflicted or refusal flow")


def bundle_report(p, folder, event, raw, prior):
    origin = attach(p, event, prior, raw)
    target = folder / "out" / p.run_id
    names = {"report.json", "report.md", "diagnostics.jsonl", "inputs.json"}
    names.update(d["logRef"] for d in decode(event["reportJson"])["diagnostics"] if d["logRef"])
    for path in sorted(names):
        copy(origin / key(path), target / path)
    event["outputs"] = snapshot(target)


class Rejections:
    def __init__(self, op):
        self.op = op
        self.specs = policy_inventory()
        self.logs = op.records / "policy"
        self.root = self.logs / "captures"
        self.root.mkdir(parents=True)
        self.cases = {}
        self.baseline = original_bundle(op.workflow.positives["json"], self.root / "baseline")

    def folder(self, name):
        require(name in self.specs and name not in self.cases, "unplanned or repeated T11 case")
        folder = self.root / name
        folder.mkdir()
        (folder / "before").mkdir()
        (folder / "after").mkdir()
        return folder

    def capture(self, p, name, folder, changes, cause, commands, *, trial_raw=None):
        spec = self.specs[name]
        plan = {
            "runId": p.run_id,
            "commit": p.plan["revision"],
            "status": "REJECTED",
            "changes": changes,
            "commands": commands,
            "cause": cause,
            "inlineLog": "/checks/inlineLog",
        }
        if spec["flow"] == "trial":
            review = verified_review()
            put(folder / "review.log", review)
            plan["reviewSha256"] = digest(review)
        fixture = fixture_identity(name, self.baseline, plan)
        save(
            folder / "plan.json",
            {"case": plan, "fixtureSha256": fixture, "source": spec, "authoritySha256": p.authority_sha},
        )
        # The independent plan is sealed on disk before observing results.
        self.cases[name] = plan
        record = []
        middle = None
        for request in commands:
            stage = request["stage"]
            raw = trial_raw if stage == "trial" else folder / "raw" / stage
            prior = set(p.app.glob("out/*/out/*/report.json"))
            event = invoke(p, request, raw, stage=stage, trace=True)
            event["fixtureSha256"] = fixture
            record.append(event)
            check_launches(raw, request, event)
            if stage == "preflight" and spec["flow"] == "trial":
                require(
                    event["exit"] == 0 and sha(folder / "review.log") == plan["reviewSha256"],
                    "trial trust preflight failed",
                )
                event["reviewSha256"] = plan["reviewSha256"]
            if stage in ("trial", "test"):
                middle = event.copy()
                prior_log(folder, p, stage, event)
                if stage == "test":
                    p.inject([observed(p.selected, event, 3)])
            if stage == "report":
                bundle_report(p, folder, event, raw, prior)
        save(folder / "capture.json", {"case": name, "commands": record})
        return middle

    def trial(self, op, p, command, trial_raw):
        require(op is self.op and p.role in TRIALS, "unapproved trial")
        name = p.role
        folder = self.folder(name)
        changes = review_change(p, folder)
        controls = [
            p.command("describe") | {"stage": "preflight"},
            command | {"stage": "trial"},
            p.command("report", "--strict", "--run-id", p.run_id) | {"stage": "report"},
        ]
        return self.capture(
            p, name, folder, changes, planned_cause(*TRIALS[name]), controls, trial_raw=trial_raw
        )

    def conflict(self, command):
        name = "conflict-" + command
        p = Pilot(self.op, name, "priority", identity())
        with p.fresh():
            p.reserve()
            self.op.workflow.setup(p, "unpublished", "openapi")
            folder = self.folder(name)
            other = identity()
            preflight = p.command("describe") | {"stage": "preflight"}
            event = p.command(
                command, *(["--strict"] if command == "report" else []), "--run-id", p.run_id, env_id=other
            ) | {"stage": command}
            changes = {}
            physical(
                folder, "invocation.json", invocation(event, p.run_id), invocation(event, other), changes
            )
            commands = [preflight, event]
            if command == "test":
                commands.append(p.command("report", "--strict", "--run-id", p.run_id) | {"stage": "report"})
            self.capture(
                p, name, folder, changes, planned_cause("policy", "RUN_CONFLICT", "disagree"), commands
            )

    def replay(self, p, folder):
        """Offer every byte of the old bundle under a new, unissued ID."""
        fresh = identity()
        old = p.selected
        p.run_id = fresh
        p.selected = p.app / "out" / fresh
        copy_tree(old, p.selected)
        offer = folder / "after" / "out" / fresh
        offer.parent.mkdir(parents=True)
        copy_tree(p.selected, offer)
        changes = {"out/" + fresh + "/" + name: [None, h] for name, h in snapshot(p.selected).items()}
        return changes, planned_cause("policy", "UNKNOWN_RUN", fresh)

    def inert(self):
        for name, spec in self.specs.items():
            if spec["flow"] in ("static", "evidence"):
                self.op.call("policy-" + name, self.static_case, name)

    def static_case(self, name):
        positive = self.op.workflow.positives["json"]
        text = self.op.workflow.positives["text"]
        other = text.area / "final/project/out" / text.run_id
        subset = positive.area / "subset/project/out" / positive.run_id
        prefix = decode(direct(self.op.records / "cli/commands/check.prefix.json/stdout").read_bytes())
        partial = (
            positive.area / "final/project/out" / identifier(prefix["runId"]) / "check/link/development.json"
        )
        folder = self.folder(name)
        # Never edit a successful profile or the working PR grant.
        p = clone.copy(positive)
        p.plan = clone.deepcopy(positive.plan)
        with p.branch():
            if name == "replay":
                changes, cause = self.replay(p, folder)
            else:
                changes, cause = inject(name, p, folder, other, subset, partial)
            commands = [
                p.command("read-report", "--run-id", p.run_id) | {"stage": "preflight"},
                p.command("report", "--strict", "--run-id", p.run_id) | {"stage": "report"},
            ]
            self.capture(p, name, folder, changes, cause, commands)

    def verify(self):
        path = self.logs / "trusted.json"
        save(path, {"baseline": self.baseline, "cases": self.cases})
        result = external_validator("tests/policy/check.py", [path, self.root], self.logs / "verified")
        return {"planSha256": sha(path), "verification": decode(result)}
