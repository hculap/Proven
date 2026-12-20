"""Shape and join of the independently pinned admissions. No executable imports."""

import re
from pathlib import Path

from toolchain import artifacts
from toolchain.trials.channel import OID, TRIAL, digest, identity, require
from toolchain.trials.judge.records import checksum, exact, read, sha

REPO = Path(__file__).absolute().parents[2]
LOCK = REPO / "toolchain/cycle/acceptance.lock.json"
BINDING = read(LOCK)["bindingSha256"]
BRANCH = "ci/proven-adjudication"
WORKFLOW = ".github/workflows/adjudicate.yml"
POLICY = "policy/adjudication.json"
ROLES = ("base", "extension", "reproduction", "replay")
TRIALS = {"extension": "t13", "replay": "t13-replay"}
PAIRS = (("base", "reproduction"), ("extension", "replay"))
RELEASE = ("native", "public")
RUN = re.compile(r"p-[0-9a-f]{32}")


def positive(v):
    require(type(v) is int and 0 < v < 2**63, "invalid identifier")
    return v


def artifact(info, name):
    exact(info, "name id digest size_in_bytes")
    require(
        info["name"] == name
        and re.fullmatch("sha256:[0-9a-f]{64}", info["digest"])
        and positive(info["size_in_bytes"]) <= 64 << 30,
        "unexpected artifact",
    )
    positive(info["id"])


def address(role, run, snapshot):
    require(role in ROLES and RUN.fullmatch(run), "unknown role or run")
    if role in TRIALS:
        return "state/operator/issued/" + checksum(snapshot) + "/project/out/" + run
    require(snapshot is None, "unexpected snapshot")
    return "evidence/cli/work/project/out/" + run


def descriptor(args):
    """Project public immutable identifiers only. Never copy a measurement into Git."""
    path, pin = args.measurement
    m = read(Path(path), checksum(pin))
    role = args.role
    row = {
        "format": "proven.adjudication.source.v1",
        "role": role,
        "runId": args.run_id,
        "directory": address(role, args.run_id, args.snapshot),
        "measurementSha256": pin,
        "reportSha256": args.report_sha256,
        "recordSha256": args.record_sha256,
        "archiveSha256": m["archiveSha256"],
        "attempt": 1,
        "job": positive(args.job),
        "repository": artifacts.REPO,
    }
    if role in TRIALS:
        origin, candidate = m["acquisition"], m["candidate"]
        worker, trial = origin["worker"], candidate["trial"]
        require(
            m["format"] == "proven.trial.archive.v1"
            and candidate["state"] == "submitted"
            and worker["id"] == args.job
            and worker["conclusion"] == "success"
            and worker["labels"] == ["ubuntu-24.04"]
            and worker["name"] == f"session ({trial})"
            and bool(m.get("client")) == (role == "extension")
            and (role != "extension" or m.get("preparation")),
            "unrelated or unsubmitted worker",
        )
        row.update(
            run=origin["run"],
            control=origin["control"],
            trial=trial,
            commit=m["sdk"]["sourceRevision"],
            snapshot=args.snapshot,
            submissionSha256=candidate["source"],
            manifestSha256=m["manifest"],
            files=m["files"],
            assignmentSha256=m["assignment"],
            artifact=origin["artifact"],
            ref="refs/heads/ci/proven-studies",
            workflow=".github/workflows/study.yml",
        )
    else:
        require(
            m["repository"] == artifacts.REPO
            and m["attempt"] == 1
            and m["runId"] == f"gh-{m['run']}-1",
            "unrelated qualification",
        )
        row.update(
            run=m["run"],
            control=m["commit"],
            commit=m["subject"],
            baseline=m["baseline"],
            admissionSha256=m["admissionSha256"],
            inputsSha256=m["inputsSha256"],
            manifestSha256=m["checksumsSha256"],
            artifact=m["artifact"],
            ref="refs/heads/" + m["branch"],
            workflow=m["workflow"],
        )
    validate(role, row)
    return row


def validate(role, row):
    trial = role in TRIALS
    exact(
        row,
        "format role runId directory measurementSha256 reportSha256 recordSha256 "
        "archiveSha256 attempt job repository run control commit manifestSha256 artifact ref workflow "
        + (
            "trial snapshot files assignmentSha256 submissionSha256"
            if trial
            else "baseline admissionSha256 inputsSha256"
        ),
    )
    for k in row:
        if k.endswith("Sha256"):
            checksum(row[k])
    require(
        row["format"] == "proven.adjudication.source.v1"
        and row["role"] == role
        and row["repository"] == artifacts.REPO
        and positive(row["attempt"]) == 1
        and positive(row["run"])
        and positive(row["job"])
        and OID.fullmatch(row["control"])
        and OID.fullmatch(row["commit"])
        and row["directory"] == address(role, row["runId"], row.get("snapshot")),
        "unrelated source role or path",
    )
    if trial:
        require(
            TRIAL.fullmatch(row["trial"])
            and positive(row["files"])
            and row["ref"] == "refs/heads/ci/proven-studies"
            and row["workflow"] == ".github/workflows/study.yml",
            "untrusted trial",
        )
        artifact(row["artifact"], f"trial-{row['trial']}-1")
    else:
        require(
            OID.fullmatch(row["baseline"])
            and row["ref"] == "refs/heads/ci/proven-acceptance"
            and row["workflow"] == ".github/workflows/qualification.yml",
            "untrusted qualification",
        )
        artifact(row["artifact"], "qualification-1")


def roster(rows):
    exact(rows, " ".join(ROLES))
    for role, row in rows.items():
        validate(role, row)
    for k in (
        "job",
        "run",
        "runId",
        "reportSha256",
        "recordSha256",
        "measurementSha256",
        "archiveSha256",
    ):
        require(len({v[k] for v in rows.values()}) == len(ROLES), "reused source " + k)
    require(
        all(rows[a]["commit"] == rows[b]["commit"] for a, b in PAIRS)
        and rows["extension"]["trial"] != rows["replay"]["trial"]
        and rows["extension"]["snapshot"] == rows["replay"]["snapshot"]
        and rows["extension"]["submissionSha256"] == rows["replay"]["submissionSha256"],
        "different reproduction input",
    )


def sidecars(row):
    run = row["runId"]
    if row["role"] not in TRIALS:
        return {
            "evidence/" + p
            for p in (
                "run-id",
                "runner.txt",
                "controller-status.log",
                "proven.sha256",
                "admission/decision.json",
                "cli/qualification.json",
                "cli/authority.json",
                f"cli/private/records/{run}.json",
            )
        }
    slot = row["directory"].split("/project/out/")[0]
    names = {
        slot + "/" + p
        for p in (
            "projection.json",
            "grant/authority.json",
            "receipt.json",
            f"grant/private/records/{run}.json",
        )
    }
    if row["role"] == "replay":
        names.add("state/operator/original/receipt.json")
    return names | {"evidence/source.json", "evidence/submission.json"}


def reconcile(raw, root, row, files):
    """Cross-check the selected run against its operator's private full-file anchor."""
    role, run = row["role"], row["runId"]
    report = read(root / "report.json", row["reportSha256"])
    receipt = report["checks"]["checkerReceipt"]
    require(
        re.fullmatch(r"acceptance/[1-9][0-9]{0,19}/receipt[.]json", receipt),
        "unexpected strict receipt path",
    )
    final = read((root / receipt).parent / "final.json", row["recordSha256"])
    decision = read(root / receipt)
    elf = sha(root / "bin/inventory")
    require(
        report["run"]["commit"] == row["commit"]
        and report["run"]["runId"] == run
        and report["run"]["scope"] == ("STANDALONE" if role in TRIALS else "PR")
        and report["run"]["profile"] == ("extension" if role in TRIALS else "base")
        and report["run"]["status"] == "PASS"
        and report["run"]["transport"] == "native"
        and final["status"] == "consumed"
        and final["failure"] is None
        and decision["stage"] == "strict"
        and decision["checker"] == BINDING
        and decision["challenge"] == final["challenge"]
        and decision["record"] == row["recordSha256"]
        and all(
            report["build"][k] == elf
            for k in ("verdictSha256", "executedSha256", "publishedSha256")
        ),
        "mixed or unsuccessful strict run",
    )
    tag = f"gh-{row['run']}-1"
    if role in TRIALS:
        source = read(raw / "evidence/source.json")
        cfg = source["assignment"]
        slot = raw / row["directory"].split("/project/out/")[0]
        auth = slot / "grant"
        issue = read(slot / "receipt.json")
        submitted = read(raw / "evidence/submission.json")
        projection = read(slot / "projection.json", issue["projectionSha256"])
        replay = role == "replay"
        original = sha(raw / "state/operator/original/receipt.json") if replay else None
        require(
            source["controller"] == row["control"]
            and source["job"] == tag
            and source["transfer"]["exit"] == 0
            and source["sdk"] == cfg["sdk"]
            and cfg["sdk"]["signed"] is True
            and cfg["sdk"]["identity"]["revision"] == row["commit"]
            and identity(cfg) == row["assignmentSha256"]
            and cfg["task"] == "T13"
            and cfg["profile"] == TRIALS[role]
            and cfg["trial"] == issue["trialId"] == row["trial"]
            and cfg["project"] == "inventory"
            and cfg["arm"] == "T13"
            and cfg["start"] == "supplied"
            and cfg["budget"]["iterations"] == 30
            and cfg["budget"]["activeSeconds"] == 7200
            and (
                (
                    cfg.get("client") is None
                    and cfg["exercise"] == "reproduction"
                    and cfg["format"] == "proven.operator.exercise.v1"
                    and cfg["exerciseInputs"] == row["submissionSha256"]
                )
                if replay
                else cfg.get("client")
            )
            and cfg.get("originalSha256") == original
            and issue["readOnlyBase"] is False
            and issue["mode"] == ("replay" if replay else "issue")
            and issue["originalSha256"] == original
            and issue["authoritySha256"] == sha(auth / "authority.json")
            and issue["policySha256"] == cfg["policySha256"]
            and issue["reviewSha256"] == cfg["reviewSha256"]
            and identity(projection["candidate"]) == row["snapshot"]
            and submitted["finish"] == "submitted"
            and identity(submitted["files"]) == row["submissionSha256"]
            and projection["candidate"]
            == {k: digest(v.encode()) for k, v in submitted["files"].items()},
            "wrong trial scope, projection or replay",
        )
        extra = {
            "issuanceSha256": sha(slot / "receipt.json"),
            "originalSha256": original,
            "projectionSha256": issue["projectionSha256"],
            "sdkSha256": identity(cfg["sdk"]),
        }
    else:
        ev = raw / "evidence"
        auth = ev / "cli"
        approval = read(ev / "admission/decision.json", row["admissionSha256"])
        q = read(auth / "qualification.json")
        require(
            (ev / "run-id").read_text() == tag + "\n"
            and (ev / "runner.txt").read_text().splitlines()[:3]
            == [row["commit"], str(row["run"]), "1"]
            and (ev / "controller-status.log").read_bytes() == b""
            and approval["status"] == "ADMITTED"
            and approval["candidateExecuted"] is False
            and approval["exit"] == 0
            and approval["baseline"] == row["baseline"]
            and approval["subject"] == q["subject"] == row["commit"]
            and approval["controller"] == q["controller"] == row["control"]
            and q["tests"] == [f"T{i:02}" for i in range(1, 13)]
            and q["scope"] == "PR"
            and q["status"] == "PASS"
            and q["runId"] == run
            and q["reportSha256"] == row["reportSha256"]
            and q["receipt"] == decision
            and q["source"] == row["inputsSha256"] == sha(ev / "proven.sha256")
            and q["controllerRun"] == tag
            and q["elf"] == elf
            and q["operator"] == sha(auth / "authority.json"),
            "unrelated protected qualification",
        )
        extra = {"qualificationSha256": sha(auth / "qualification.json")}
    path = auth / "private/records" / (run + ".json")
    anchor = read(path)
    require(
        anchor["project"] == "inventory"
        and anchor["files"] == files
        and anchor["runId"] == run
        and anchor["inputsSha256"] == report["inputs"]["sha256"],
        "missing or mixed private run ledger",
    )
    return dict(
        authoritySha256=sha(auth / "authority.json"),
        anchorSha256=sha(path),
        filesSha256=identity(files),
        elfSha256=elf,
        receipt=decision,
        **extra,
    )
