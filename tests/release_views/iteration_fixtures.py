"""Ephemeral arithmetic fixtures. No guest, archive, grant, review or authentic SDK."""

import hashlib
import json
from pathlib import Path

RULE = (
    Path(__file__).absolute().parents[2] / "docs/POC-ITERATION-SCOPE.md"
).read_bytes()
VIEWS = ("baseline", "edited", "broken", "repair")
SUITES = ("endpoint", "domain", "prove", "build", "background")
REVISION = "0" * 40


def encode(value):
    return (
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )


def sha(value):
    return hashlib.sha256(
        value if isinstance(value, bytes) else encode(value)
    ).hexdigest()


TOOLS = {k + "Sha256": sha(k) for k in ("workflow", "oracle", "observer", "guest")}


def project(name):
    snapshots = {}
    for view in VIEWS:
        effective = "repair" if view == "broken" else view
        if name == "hello" and effective == "repair":
            effective = "baseline"
        sources = {
            "proofs/Lib.antt": sha("hole" if view == "broken" else "term"),
            "bodies/Lib.rt": sha([name, effective]),
            "specs/Lib.antt": sha("spec" if name == "hello" else effective),
        }
        policy = "iteration-" + effective
        if name == "hello":
            policy = "hello" if view == "edited" else "hello-edited"
        snapshots[view] = {
            "files": sources,
            "rules": f"reviews/{policy}.json",
            "authoritySha256": None,
        }
    return {"project": name, "publication": name, "snapshots": snapshots}


def window(suite, criterion, view):
    dev = suite in ("endpoint", "domain")
    failed = view == "broken"
    warm = view != "baseline"
    kind = "endpoint" if suite == "endpoint" else "domain"
    case = [kind, "baseline" if kind == "endpoint" and view == "repair" else view]
    start = (VIEWS.index(view) + 1) * 100_000_000_000
    elapsed = 900_000_000 if warm else 15_000_000_000
    limit = 3_000_000_000 if suite == "endpoint" else 10_000_000_000
    pid = 10 + VIEWS.index(view) if dev and not failed else None
    outcome = "PROVED" if not dev else ("RELOADED" if warm else "STARTING")
    if failed:
        outcome = (
            "RELOAD_FAILED"
            if dev
            else "FAILED"
            if suite == "background"
            else "REJECTED"
        )
    elf = None if failed else sha(["elf", case])
    run = "p-" + sha([suite, view])[:32]
    return {
        "suite": suite,
        "criterion": criterion,
        "view": view,
        "warm": warm,
        "startNs": start,
        "stopNs": start + elapsed,
        "elapsedNs": elapsed,
        "upperNs": elapsed + int(warm),
        "ceilingExclusiveNs": limit if warm else None,
        "missed": False,
        "result": outcome,
        "runId": run,
        "snapshot": sha(["snapshot", case]),
        "inputsSha256": sha(["inputs", case]),
        "dependenciesSha256": sha(["dependencies", case]),
        "stateSha256": sha(["state", run]),
        "actionsSha256": sha(["actions", run]),
        "verdictSha256": elf,
        "publicationSha256": elf,
        "proofSha256": None if failed else sha(["proof", run]),
        "elfSha256": elf,
        "servicePid": pid,
        "wireSha256": None if failed else sha(["wire", case]),
    }


class Packet:
    """Temporary records for rejection tests. All trust roots must be test doubles."""

    def __init__(self):
        rev, author, control = REVISION, "codex-coordinator", "1" * 40
        self.sdk = dict(
            format="proven.operator.sdk.v1",
            signed=True,
            identity={
                "revision": rev,
                "ref": "refs/tags/sdk-v0.0.0-r10",
                "attempt": 1,
                "run": 11,
                "runId": "gh-11-1",
                "sourcesSha256": sha("source"),
                "image": "ubuntu24/inert@sha256:" + sha("image"),
            },
            release={
                "format": "proven.operator.release.v1",
                "authority": {"policy": {"sourceRevision": rev}},
                "manifestSha256": sha("signed manifest"),
                "tag": "sdk-v0.0.0-r10",
            },
            **{
                k + "Sha256": sha(k)
                for k in ("archive", "compiler", "cli", "sdkLock", "receipt")
            },
        )
        self.request = {
            "format": "proven.iteration.request.v1",
            "sdk": self.sdk,
            "sdkSha256": sha(self.sdk),
            "source": rev,
            "workflowSha256": TOOLS["workflowSha256"],
            "requirementsSha256": sha(RULE),
            "oracleSha256": TOOLS["oracleSha256"],
            "author": author,
            "suites": list(SUITES),
        }
        self.plan = {
            "format": "proven.iteration.v1",
            "revision": rev,
            "session": "gh-21-1",
            "oracleSha256": TOOLS["oracleSha256"],
            "cliSha256": sha("cli"),
            "sdkLockSha256": sha("sdkLock"),
            "projects": {"endpoint": project("hello"), "domain": project("admission")},
        }
        metadata = {
            f"{when}/{key}.json": sha([when, key])
            for when in ("metadata", "after")
            for key in ("run", "job", "jobs", "commit", "artifacts")
        }
        self.replays, self.acquisitions = {}, {}
        for i, name in enumerate(SUITES):
            criterion = ("LAT01", "LAT02", "LAT03", "LAT04", "LAT04")[i]
            app = "hello" if not i else "admission"
            row = {
                "criterion": criterion,
                "project": app,
                "publication": app,
                "status": "OBSERVED",
                "sessionSha256": sha([i, "session"]),
                "eventsSha256": sha([i, "events"]),
                "measuredSha256": sha([i, "measured"]),
                "setupNs": 500,
                "checkerRecords": {
                    "count": 22 if name == "background" else 11,
                    "recordsSha256": sha([i, "checker"]),
                },
                "windows": [window(name, criterion, v) for v in VIEWS],
            }
            self.replays[name] = {
                "format": "proven.iteration.audit.v1",
                "requirementsSha256": sha(RULE),
                "session": "gh-21-1",
                "revision": rev,
                "sdkLockSha256": sha("sdkLock"),
                "cliSha256": sha("cli"),
                "compilerSha256": sha("compiler"),
                "manifestSha256": sha("signed manifest"),
                "status": "OBSERVED",
                "suites": {name: row},
            }
            self.acquisitions[name] = {
                "format": "proven.iteration.transport.v1",
                "scope": "signed-suite-transport",
                "suite": name,
                "lane": name,
                "sdkRevision": rev,
                "sdkSha256": sha(self.sdk),
                "source": rev,
                "control": control,
                "tree": "2" * 40,
                "parents": [rev],
                "sourcesSha256": sha("sources"),
                "workflowSha256": TOOLS["workflowSha256"],
                "run": 21,
                "job": 100 + i,
                "attempt": 1,
                "runConclusion": "success",
                "jobConclusion": "success",
                "failures": [],
                "releaseCredit": False,
                "artifact": {
                    "id": 200 + i,
                    "name": f"iteration-{name}-1",
                    "digest": "sha256:" + sha([i, "zip"]),
                    "size_in_bytes": 8192,
                },
                "archiveSha256": sha([i, "raw"]),
                "manifestSha256": sha([i, "manifest"]),
                "metadataSha256": metadata
                | {
                    "metadata/job.json": sha([i, "job"]),
                    "after/job.json": sha([i, "job"]),
                },
                "workerSha256": sha([i, "worker"]),
                "observerSha256": TOOLS["observerSha256"],
                "guestSha256": TOOLS["guestSha256"],
                "installedVerificationSha256": sha("inspection"),
                "files": 512,
                "bytesWithManifest": 16384,
                "closedBackgroundJobs": 4 if name == "background" else 0,
                "closedCheckerRecords": row["checkerRecords"]["count"],
            }
        self.observed = {
            "format": "proven.iteration.observations.v1",
            "decision": "NEEDS_INDEPENDENT_REVIEW",
            "releaseCredit": False,
            "revision": rev,
            "sdkSha256": sha(self.sdk),
            "source": rev,
            "control": control,
            "run": 21,
            "author": author,
            "requirementsSha256": sha(RULE),
            "oracleSha256": TOOLS["oracleSha256"],
        }
        self.review = {
            "format": "proven.iteration.review.v1",
            "decision": "VERIFIED",
            "reviewer": "inert-reviewer",
            "author": author,
            "independent": True,
            "participantsExcluded": True,
            "findings": {
                k: "inert fixture"
                for k in (
                    "LAT01",
                    "LAT02",
                    "LAT03",
                    "LAT04",
                    "installation",
                    "timing",
                    "edits",
                    "execution",
                )
            },
        }

    def rows(self, name):
        return self.replays[name]["suites"][name]["windows"]

    def seal(self):
        """Recompute all outer digests so negative tests reach the substantive checks."""
        sdk = sha(self.sdk)
        self.observed["sdkSha256"] = self.request["sdkSha256"] = sdk
        raw = {"request.json": encode(self.request), "plan.json": encode(self.plan)}
        self.observed["requestSha256"] = sha(self.request)
        suites = self.observed["suites"] = {}
        for name, auth in self.acquisitions.items():
            replay = self.replays[name]
            replay["planSha256"] = sha(self.plan)
            auth.update(
                planSha256=sha(self.plan),
                replaySha256=sha(replay),
                requestSha256=sha(self.request),
                sdkSha256=sdk,
            )
            raw[name + "/authenticated.json"] = encode(auth)
            raw[name + "/replay.json"] = encode(replay)
            suites[name] = {
                k: auth[k]
                for k in (
                    "job",
                    "archiveSha256",
                    "artifact",
                    "manifestSha256",
                    "planSha256",
                    "replaySha256",
                )
            }
            suites[name]["acquisitionSha256"] = sha(auth)
        self.observed["files"] = {k: sha(v) for k, v in raw.items()}
        raw["observations.json"] = encode(self.observed)
        self.review["observationsSha256"] = sha(self.observed)
        raw["review.json"] = encode(self.review)
        self.approved = {
            "format": "proven.iteration.eligibility.v1",
            "revision": REVISION,
            "sdkSha256": sdk,
            "reviewer": self.review["reviewer"],
            "reviewSha256": sha(self.review),
            "observationsSha256": sha(self.observed),
            "iterationLatency": "VERIFIED",
            "releaseCredit": False,
        }
        return {"iteration/" + k: v for k, v in raw.items()} | {
            "iteration/requirement.md": RULE,
            "iteration/eligibility.json": encode(self.approved),
        }


def conflicting_observations():
    """Each caller recomputes all public hashes. The data must still be rejected."""
    domain = ("domain", "prove", "build", "background")
    packet = Packet()
    packet.acquisitions["build"]["installedVerificationSha256"] = sha("other install")
    yield "different installed SDK inspection", packet
    for field in ("project", "publication"):
        packet = Packet()
        packet.plan["projects"]["domain"][field] = "foreign"
        for name in domain:
            packet.replays[name]["suites"][name][field] = "foreign"
        yield "foreign business " + field, packet
    for field in ("snapshot", "inputsSha256", "dependenciesSha256", "wireSha256"):
        packet = Packet()
        for name in domain:
            packet.rows(name)[1][field] = packet.rows("endpoint")[1][field]
        yield "aliased across projects " + field, packet
    for field in ("dependenciesSha256", "wireSha256"):
        packet = Packet()
        for name in domain:
            packet.rows(name)[3][field] = packet.rows(name)[0][field]
        yield "unchanged after business edit " + field, packet
    for other, view in (("domain", 0), ("endpoint", 1)):
        packet = Packet()
        prior = packet.rows(other)[view]["elfSha256"]
        for key in ("elfSha256", "verdictSha256", "publicationSha256"):
            packet.rows("build")[3][key] = prior
        yield "same image answered differently " + other, packet
