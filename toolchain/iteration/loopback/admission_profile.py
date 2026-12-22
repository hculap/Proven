"""One fixed unsigned Admission exercise, with no external authority or result inputs."""

import re

MODES = {b"admission-peer-01\n": "prove", b"admission-reload-01\n": "dev"}
PROJECT = "admission"
FORMAT = "proven.admission-latency.v1"
INTENT = "eb441ca4ed4082e11fff135cb74db7e709b9549686015e62fda72d87a6cf273f"
BUILD = (".bazelversion", ".bazelrc", "MODULE.bazel", "MODULE.bazel.lock")
CPU = {"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "abm", "sse4_2",
       "popcnt", "cx16", "lahf_lm"}
TIMING = ("domain", "fixtures", "limits", "observe", "scenarios")


def additions(here):
    sdk = here.parents[2] / "tests/sdk"
    return [
        here / "admission_profile.py", here / "admission_run.py", sdk / "admission_review.py",
        sdk / "developer/capture.py", sdk / "developer/jobs.py",
        *(sdk / "iteration" / (name + ".py") for name in TIMING),
    ]


def grants(marker):
    mode = MODES[marker]
    fields = {"releaseCredit": False, "project": PROJECT}
    return {
        "rustPeer": {"format": "proven.rust-peer.v1", **fields},
        "admissionLatency": {"format": FORMAT, "mode": mode, "intentSha256": INTENT, **fields},
        **({"reload": {"format": "proven.reload.v1", **fields}} if mode == "dev" else {}),
    }


def enrolled(plan, marker):
    from probes import require
    from subjects import checksum, encode

    require(marker in MODES, "not an enrolled Admission exercise")
    expected = {
        "format": "proven.iteration.v1", "releaseCredit": False, "signed": False,
        "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        **grants(marker),
    }
    names = {
        "probes.py", "probe.py", "hostcost.py", "handoff_observer.py", "chain.py", "run.py",
        "rust_run.py", "rust_receipts.py", "subjects.py", "cases.py",
        "admission_profile.py", "admission_run.py", "admission_review.py", "capture.py", "jobs.py",
        *(name + ".py" for name in TIMING),
    }
    if "reload" in expected:
        names.add("rust_reload.py")
    tools = plan["loopbackProbe"]["tools"]
    expected["loopbackProbe"] = {
        "format": "proven.loopback-probe.v1", "tools": tools, "releaseCredit": False,
    }
    require(
        plan.keys() == expected.keys() | {"session", "revision", "controller", "cliSha256",
                                          "sdkLockSha256", "inputs"}
        and encode({k: plan[k] for k in expected}) == encode(expected)
        and tools.keys() == names and all(checksum(pin) for pin in tools.values())
        and re.fullmatch("gh-[1-9][0-9]*-1", plan["session"])
        and all(re.fullmatch("[0-9a-f]{40}", plan[k]) for k in ("revision", "controller"))
        and checksum(plan["cliSha256"]) and checksum(plan["sdkLockSha256"]),
        "wrong unsigned Admission plan, observer or mode",
    )
    return MODES[marker]


def subject(controls, pin, lock, documents, compiler, bazel):
    """Use the original reviewed application rules with the peer plan's exact control layout."""
    from admission_review import approved
    from domain import INTENT as approved_intent
    from fixtures import Fixtures, installed_files, split_proof
    from limits import VIEWS
    from probes import require
    from subjects import ENV, PROOF, checksum, direct, files, identity, read, sub

    class Admission(Fixtures):
        def __init__(self):
            plan = read(direct(controls, "plan.json"), pin)
            marker = direct(controls, "experiment.txt").read_bytes()
            self.mode = enrolled(plan, marker)
            self.suite = "domain" if self.mode == "dev" else "prove"
            self.name = self.publication = PROJECT
            self.kind, self.resident = "domain", False
            self.lock, self.cli = plan["sdkLockSha256"], plan["cliSha256"]
            self.session, self.revision = plan["session"], plan["revision"]
            self.compiler = compiler
            self.release = {"sdkLockSha256": self.lock, "cliSha256": self.cli, "revision": self.revision}
            self.oracle = identity(plan["loopbackProbe"]["tools"])
            manifest = read(lock, self.lock)
            origin = manifest["origin"]
            self.root = controls / "domain"
            require(
                INTENT == approved_intent
                and self.revision == origin["sourceRevision"] and compiler == origin["compilerSha256"]
                and bazel == origin["bazelSha256"]
                and {p.name for p in controls.iterdir()} == {*BUILD, "experiment.txt", "plan.json", "domain"}
                and {p.name for p in self.root.iterdir()} == set(VIEWS)
                and files(controls) == {**plan["inputs"], "plan.json": pin}
                and "plan.json" not in plan["inputs"],
                "foreign SDK, project or fixture roster",
            )
            entries = {k: checksum(v["sha256"]) for k, v in manifest["entries"].items()
                       if v["kind"] == "file"}
            self.bundle, self.upstream = sub(entries, "share/"), sub(entries, "lib/upstream-cache/")
            self.documents_root, self.documents = documents, {}
            self.registry = self.document("projects.json")
            require(self.upstream and self.registry["revision"] == self.revision and self.registry["image"],
                    "different registry or absent upstream")
            self.sources, self.rules, self.claims = {}, {}, {}
            for view in VIEWS:
                item = sub(plan["inputs"], f"domain/{view}/")
                installed_files(self.root / view, item, item)
                version = "repair" if view == "broken" else view
                self.bind(view, {"files": item, "rules": f"reviews/iteration-{version}.json",
                                 "authoritySha256": None})
            self.line, self.column = split_proof(
                *(direct(self.root / key, PROOF).read_bytes().decode() for key in ("broken", "repair"))
            )
            require((self.line, self.column) == (9, 41) and self.rules["broken"] == self.rules["repair"],
                    "different approval or proof site")
            self.validate_changes()
            approved(self)

        def environment(self, grant):
            require(grant is None, "no external grant")
            return dict(ENV, TMPDIR="/work/tmp", PROVEN_SEALED_SDK="1")

    return Admission()
