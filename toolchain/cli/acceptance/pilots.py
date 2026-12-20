"""Issue and isolate the preapproved, standalone CLI behavior profiles.

The artifact and record roots below belong only to this operator script.
No project, protected input, case or anchor of the PR run is edited.
"""

from __future__ import annotations

import contextlib
import copy
import os
import shutil
import stat
from pathlib import Path

from capture import (
    BIN,
    REPO,
    compact,
    decode,
    digest,
    direct,
    identifier,
    key,
    put,
    read,
    require,
    save,
    sha,
    snapshot,
)

BASELINE = "normal"
FAIL = "assert!(domain_checks() != 0);"
GOAL = "returns-then-id-eq1-clause-balance"
SITE = "        let left = available - quantity;"
FAULT = "        let left = available;"
SURVIVOR = "        let left = (available - quantity);"
ADDITIONAL = f"""
#[test]
fn negative_control() {{
    {FAIL}
}}
"""
FRAGILE = """
#[total]
pub fn fragile_{n:03d}(n: u32) -> u32
    ensures unchanged {{ result ≡ n }}
{{
    0
}}
"""


def replace_once(data, before, after):
    require(before != after and data.count(before) == 1, f"changed review anchor {before!r}")
    return data.replace(before, after)


def replace_file(path, raw):
    old = direct(path)
    require(old.read_bytes() != raw, "no change to fixture")
    mode = stat.S_IMODE(old.stat().st_mode)
    old.unlink()
    put(path, raw, mode=mode)


def replace_json(path, raw):
    replace_file(path, compact(raw) + b"\n")


def stage(template, project, bundle):
    """Copy the measured project and the authenticated closure to private scratch."""
    require(not project.exists() and not bundle.exists(), "stale staging root")
    shutil.copytree(Path(template["application"]), project, ignore=shutil.ignore_patterns("out", ".git"))
    shutil.copytree(Path(template["bundle"]), bundle)
    require(
        snapshot(bundle) == template["bundleFiles"] and snapshot(project) == template["reviewed"],
        "changed staging inputs",
    )
    for folder, _, _ in os.walk(bundle):
        Path(folder).chmod(0o700)


def controls(rules, bundle):
    """Keep local PR cases and normal expected classifications intact.

    Independent qualification and T11/T12 results are outside this bounded
    standalone assessment. They cannot recursively be prerequisites here.
    """
    cases = bundle / key(rules["tests"])
    rows = read(cases)["cases"]
    local = [case for case in rows if case["kind"] != "outside"]
    removed = {case["id"] for case in rows if case["kind"] == "outside"}
    if not rules["b15"]:
        require(
            not removed and [c["key"] for c in local] == rules["required"], "inconsistent standalone review"
        )
        return []
    require({"T11", "T12"} <= removed, "would recurse into the external suite")
    for i, case in enumerate(local, 1001):
        case["key"] = i
    rules["required"] = [case["key"] for case in local]
    rules["b15"] = False
    replace_json(cases, {"cases": local})
    return sorted(removed)


def negative(role, rules, project, bundle):
    """The reviewed fixture source changes are frozen before any product call."""
    roster = bundle / key(rules["mutations"])
    baseline = bundle / key(rules["baseline"])
    if role in {"open", "unknown"}:
        path = "bodies/reserve.rt"
        require(path in rules["writable"], "unauthorized negative handler fixture")
        original = direct(project / path).read_text()
        changed = replace_once(
            original, SITE, FAULT if role == "open" else "        let left = missing_name(available);"
        )
        replace_file(project / path, changed.encode())
    elif role == "truncation":
        # The ordinary generated module contains the selected state source.
        # Extra isolated functions exercise the actual pinned diagnostic cap.
        path = "state/Stock.rt"
        original = direct(project / path).read_text()
        changed = original + "".join(FRAGILE.format(n=i) for i in range(101))
        for root in (project, baseline):
            replace_file(root / path, changed.encode())
    elif role == "failed":
        path = "tests/caller.rt"
        original = direct(project / path).read_text()
        suites = read(project / "policy/unit.json")
        require(len(suites) == 1, "unknown Rattle test targets")
        names = next(iter(suites.values()))
        names.append(names[0].rsplit("::", 1)[0] + "::negative_control")
        for root in (project, baseline):
            replace_file(root / path, (original + ADDITIONAL).encode())
            replace_json(root / "policy/unit.json", suites)
    elif role == "survived":
        reference = read(roster)
        exact = [c for c in reference["cases"] if c["id"] == "M-EXACT"]
        require(
            len(exact) == 1 and exact[0]["kind"] == "SEMANTIC" and exact[0]["edit"]["before"] == SITE,
            "unexpected sensitivity edit",
        )
        # A separate trial, never a replacement for M-EXACT. The original
        # roster and all controls still run with their untouched checks.
        survivor = copy.deepcopy(exact[0])
        survivor["id"] = "C-SURVIVES"
        survivor["edit"]["after"] = SURVIVOR
        reference["cases"].append(survivor)
        replace_json(roster, reference)
    else:
        require(role in {BASELINE, "timeout", "priority", "unproved"}, "unrecognized isolated role")


def fresh_tree(root):
    root.mkdir(mode=0o700)
    direct(root, True)


def remove_scratch(path, owner):
    """Only direct scratch children populated and checked by this operator."""
    require(path.parent == owner and path.name == "slot" and direct(path, True), "not a scratch slot")
    for folder, _, _ in os.walk(path, followlinks=False):
        direct(Path(folder), True).chmod(0o700)
    shutil.rmtree(path)


def copy_tree(source, target):
    direct(source, True)
    require(not target.exists() and not target.is_symlink(), "replacement of an earlier case")
    before = snapshot(source)
    shutil.copytree(source, target)
    require(snapshot(target) == before, "altered branch copy")


class Pilot:
    """One logical grant at a time occupies the canonical CLI path.

    The CLI inventory prescribes the same path and printable ID for
    positive and negative variants in one view. Give every variant a
    separate physical evidence tree and independent authenticated scope.
    """

    def __init__(self, operator, name, role, run_id, timeout=None):
        self.op = operator
        self.name = identifier(name)
        self.role = role
        self.run_id = identifier(run_id)
        self.area = operator.records / "pilots" / self.name
        self.area.mkdir(mode=0o700, parents=True)
        self.root = operator.root / "slot"
        self.app = self.root / "project"
        self.bundle = self.root / "bundle"
        self.private = self.root / "private"
        self.authority = self.area / "authority.json"
        self.plan = copy.deepcopy(operator.template)
        self.plan.update(application=str(self.app), bundle=str(self.bundle), private=str(self.private))
        if timeout is not None:
            require(type(timeout) is int and timeout > 0, "invalid trial deadline")
            self.plan["timeoutSeconds"] = timeout
        self.selected = self.app / "out" / self.run_id
        self.diff = {}
        self.authority_sha = ""

    def issue(self):
        fresh_tree(self.root)
        fresh_tree(self.private)
        stage(self.op.template, self.app, self.bundle)
        rule_file = self.bundle / key(self.plan["rules"])
        rules = read(rule_file)
        removed = controls(rules, self.bundle)
        ordered = rules["required"]
        require(ordered and min(ordered) > 1000 and not rules["b15"], "wrong pilot checker key range")
        negative(self.role, rules, self.app, self.bundle)
        if read(rule_file) != rules:
            replace_json(rule_file, rules)
        self.plan["reviewed"] = snapshot(self.app)
        self.plan["bundleFiles"] = snapshot(self.bundle)
        save(self.authority, self.plan)
        self.authority_sha = sha(self.authority)
        self.seal_bundle()
        self.diff = {
            "profile": rules["profile"],
            "runId": self.run_id,
            "scope": "STANDALONE",
            "role": self.role,
            "reason": "The frozen CLI scenarios use one printable ID per view. Independent physical trees isolate the pilots. No pilot receipt is a PR proof or test.",
            "grantSha256": self.authority_sha,
            "revision": self.plan["revision"],
            "externalRoles": removed,
            "standaloneKeys": ordered,
            "inputRootSha256": digest(compact(self.plan["reviewed"])),
            "parent": self.op.parent_id,
        }
        save(self.area / "scope.json", self.diff)
        self.originals()

    def originals(self):
        require(
            read(self.authority) == self.plan and sha(self.authority) == self.authority_sha,
            "pilot grant drift",
        )
        require(
            snapshot(self.app, skip=("out",)) == self.plan["reviewed"]
            and snapshot(self.bundle) == self.plan["bundleFiles"],
            "changed pilot application or authority",
        )

    def seal_bundle(self):
        for folder, _, _ in os.walk(self.bundle, topdown=False):
            Path(folder).chmod(0o500)

    @property
    def publication(self):
        return read(self.selected / "state.json")["proof"]

    def reserve(self):
        require(not self.selected.exists(), "controller cannot reserve an existing run")
        put(self.private / "next-run-id", (self.run_id + "\n").encode(), mode=0o400)

    def verify(self, *, proof=False):
        self.originals()
        require(not (self.private / "next-run-id").exists(), "unused one-shot run reservation")
        anchor = read(self.private / "records" / (self.run_id + ".json"))
        state = read(self.selected / "state.json")
        require(
            self.run_id == state["runId"] == anchor["runId"]
            and anchor["files"] == snapshot(self.selected)
            and state["sourceId"] == anchor["sourceId"]
            and state["inputs"] == state["after"]
            and state["revision"] == self.plan["revision"]
            and anchor["inputsSha256"] == digest(compact(state["inputs"])),
            "pilot record authentication failed",
        )
        if proof:
            p = state["proof"]
            require(
                p["status"] == "PROVED"
                and p["identity"] == sha(self.selected / key(p["executable"]))
                and p["identity"]
                == sha(
                    self.selected
                    / key(p["directory"])
                    / "link/products"
                    / (identifier(p["name"]) + ".verdict")
                ),
                "pilot proof and executable differ",
            )
        return state

    def snapshot_as(self, name):
        save(
            self.area / ("identity-" + identifier(name) + ".json"),
            {**self.diff, "files": snapshot(self.root)},
        )
        copy_tree(self.root, self.area / name)

    @contextlib.contextmanager
    def fresh(self):
        self.issue()
        yield self
        self.originals()
        self.snapshot_as("final")
        remove_scratch(self.root, self.op.root)

    @contextlib.contextmanager
    def branch(self, origin="final", retain=None):
        copy_tree(self.area / key(origin), self.root)
        self.originals()
        yield self
        if retain:
            self.snapshot_as(retain)
        remove_scratch(self.root, self.op.root)

    def command(self, *args, env_id=None):
        return {
            "argv": [str(BIN), *args, "--app", str(self.app), "--json"],
            "cwd": str(REPO),
            "envRunId": env_id,
        }

    def inject(self, observations):
        """Forward true observed failures to a fresh, rejection-only pilot.

        The inspected record deliberately has no program, proof or test.
        Preserve the original diagnostic bytes and every referenced log.
        """
        state = self.verify()
        require(
            self.role == "priority"
            and not state["proof"]
            and not state["tests"]
            and not state["mutations"]
            and not state["diagnostics"],
            "not an empty refusal pilot",
        )
        dest = self.private / "outside" / self.run_id / "refusals"
        names = []
        for i, item in enumerate(observations):
            name = f"observed/{i}.stdout"
            event = decode(item["stdout"])
            require(
                item["status"] != 0 and event["exit"] == item["status"] and event["diagnostics"],
                "cannot promote a successful observation to an error",
            )
            put(dest / name, item["stdout"].encode())
            names.append(name)
            for log, original in item["logs"].items():
                target = dest / "logs" / key(log)
                if target.exists():
                    require(sha(target) == sha(original), "diagnostic log collision")
                else:
                    put(target, direct(original).read_bytes())
        manifest = {
            "runId": self.run_id,
            "revision": self.plan["revision"],
            "inputsSha256": digest(compact(state["inputs"])),
            "transcripts": names,
            "files": snapshot(dest),
        }
        save(dest / "manifest.json", manifest)
