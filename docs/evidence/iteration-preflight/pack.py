"""Reconcile these two historical engineering runs. Does not confer release credit."""

import hashlib
import json
import sys
from pathlib import Path

SOURCE = "72cf8a3ed4d2fc702add735df1f726dbbd1c8357"
RECEIPT = "5af1434ab30fddd4a9e70b7a536866a4421a413136fc4a97f5e413f97a63e1ab"
DISTRIBUTION = "1eaae473e1740ed099b0cd8749f561868774458f59c5c5017e231c85c2addc4c"
TIMING = ("endpoint", "domain", "prove", "build", "background")
BATCHES = [
    (
        50865367514,
        "a6f47bc4157f214798516b99ce5c24497f2ba27d",
        "1a00a95e7a66e55bf0fff63121f02ba2d92db631ae62b60772345c9029cc4f27",
        TIMING,
    ),
    (
        50866382160,
        "1cfbc7417b9e035faecd277fb43dd462f9baed2b",
        "924d4dad3c50b0f6cbf5cbb520e6c9acf823889cf29ce224542382e799ecb252",
        ("admission",),
    ),
]


def sha(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(file):
    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError(f"duplicate key in {file}")
        return data

    return json.loads(file.read_bytes(), object_pairs_hook=unique)


def check(test, name):
    if not test:
        raise ValueError(name)


def pack(root):
    records = {}
    installations = set()
    for number, controller, oracle, suites in BATCHES:
        folder = root / str(number)
        api = read(folder / "run.json")
        jobs = read(folder / "jobs.json")["jobs"]
        artifacts = read(folder / "artifacts.json")["artifacts"]
        admission = suites == ("admission",)
        code = 0 if admission else 5
        conclusion = "success" if admission else "failure"
        check(
            api["id"] == number
            and api["repository"]["id"] == 1503483368
            and api["head_sha"] == controller
            and api["run_attempt"] == 1
            and api["head_branch"] == "feat/proven-native"
            and api["event"] == "push"
            and api["actor"]["login"] == api["triggering_actor"]["login"] == "hculap"
            and api["path"] == ".github/workflows/iteration-rehearsal.yml"
            and api["conclusion"] == conclusion
            and len(jobs) == len(suites) == len(artifacts),
            "different batch",
        )
        for name in suites:
            leg = "rehearsal-" + name
            [job] = [j for j in jobs if j["name"] == f"observe ({name})"]
            [asset] = [a for a in artifacts if a["name"] == leg + "-1"]
            archive = folder / (leg + ".zip")
            tar = folder / (leg + ".tar.zst")
            where = folder / leg
            src = where / "iteration/evidence"
            log = folder / (str(job["id"]) + ".log")
            check(
                job["run_id"] == number
                and job["head_sha"] == controller
                and job["run_attempt"] == 1
                and job["conclusion"] == conclusion
                and asset["workflow_run"]["id"] == number
                and asset["workflow_run"]["head_sha"] == controller
                and asset["digest"] == "sha256:" + sha(archive)
                and asset["size_in_bytes"] == archive.stat().st_size
                and (
                    admission
                    or b"Process completed with exit code 5." in log.read_bytes()
                ),
                "archive or job",
            )
            worker = read(src / "worker.json")
            experiment = read(src / "experiment.json")
            input_asset = read(src / "artifact.json")
            out = src / "audit/stdout"
            report = read(out)
            installations.add(sha(src / "before.json"))
            check(
                worker["controller"] == controller
                and worker["suite"] == name
                and worker["runId"] == report["session"] == f"gh-{number}-1"
                and worker["job"] == "observe"
                and worker["kernel"][-1] == "x86_64"
                and sha(src / "before.json") == sha(src / "after.json")
                and sha(src / "build.json") == RECEIPT
                and experiment["signed"] is experiment["releaseCredit"] is False
                and experiment["source"] == report["revision"] == SOURCE
                and experiment["oracleSha256"] == oracle
                and report["cliSha256"] == experiment["sdk"]["cliSha256"]
                and input_asset["digest"] == "sha256:" + DISTRIBUTION
                and input_asset["id"] == 17462079992
                and input_asset["workflow_run"]["id"] == 50858962143
                and sha(src / "sdk.lock.json") == report["sdkLockSha256"]
                and sha(src / "manifest.json") == report["manifestSha256"]
                and sha(src / "controls/plan.json") == report["planSha256"]
                and read(src / "audit/process.json")["exit"] == code
                and read(src / "guest/process.json")["exit"] == code
                and int((where / "run-audit-1/exit").read_text()) == code
                and (where / "run-audit-1/audit.json").read_bytes() == out.read_bytes(),
                f"identity or independent replay for {name}",
            )
            if admission:
                check(
                    report["status"] == "OBSERVED"
                    and report["mode"] == "engineering"
                    and report["releaseCredit"] is False
                    and len(report["runs"]) == 12,
                    "admission coverage",
                )
            else:
                check(
                    report["status"] == "OVER_BUDGET"
                    and list(report["suites"]) == [name],
                    name,
                )
                windows = report["suites"][name]["windows"]
                check(
                    [w["view"] for w in windows]
                    == ["baseline", "edited", "broken", "repair"]
                    and all(
                        w["missed"] == w["warm"] == (i > 0)
                        and w["stopNs"] - w["startNs"] == w["elapsedNs"]
                        for i, w in enumerate(windows)
                    ),
                    "measurement history",
                )
            records[name] = {
                "worker": number,
                "job": job["id"],
                "controller": controller,
                "image": worker["image"],
                "oracle": oracle,
                "exit": code,
                "artifact": asset["id"],
                "transport": asset["digest"],
                "payloadSha256": sha(tar),
                "observedSha256": sha(out),
                "sessionSha256": sha(src / "result/session.json"),
                "observed": report,
            }
    check(len(installations) == 1, "mixed installation")
    return {
        "releaseCredit": False,
        "signed": False,
        "source": SOURCE,
        "installation": installations.pop(),
        "receipt": RECEIPT,
        "distribution": DISTRIBUTION,
        "suites": records,
    }


if __name__ == "__main__":
    print(json.dumps(pack(Path(sys.argv[1])), indent=2, sort_keys=True))
