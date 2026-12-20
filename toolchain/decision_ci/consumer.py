"""Replay the same checker import, protected grant and completed report consumer."""

import shutil

from toolchain.adjudication.transport import stream
from toolchain.ci import probe
from toolchain.ci.admission import require
from toolchain.cli import prepare
from toolchain.trials.judge.records import read, sha, token

from .acquire import SELECT
from .identity import LOCK, REPO, SUBJECT, verify_operator
from .traces import audit, checker_identity

WORK = prepare.WORK
EVIDENCE = prepare.EVIDENCE
INPUT = REPO / "out/decision-ci"
AREA = WORK / "cli" / probe.PROFILE
PROJECT = AREA / "work/project"
COMMAND = EVIDENCE / "cli/report.json"
CHECKER = WORK / "checker"


def stage(index):
    """Recreate only the consumer's original paths in a new, empty guest."""
    original = index["primary"]
    run_id = token(original["qualification"]["runId"])
    stage_paths = (
        "authority.json",
        "authority.sha256",
        "private/checker",
        "private/records",
        f"work/project/out/{run_id}",
    )

    def keep(name):
        return name in SELECT or any(
            name == "evidence/cli/" + p or name.startswith("evidence/cli/" + p + "/")
            for p in stage_paths
        )

    archive = INPUT / "primary/qualification.tar.zst"
    require(sha(archive) == original["archive"], "different original archive")
    manifest, files = stream(archive, WORK, {"evidence"}, keep, directories=True)
    require(
        manifest == original["manifest"]
        and len(files) == original["files"]
        and SELECT <= files.keys(),
        "different original checksum roster",
    )
    verify_operator("primary", original, EVIDENCE)
    AREA.mkdir(parents=True, mode=0o700)
    for name in ("work", "private", "authority.json", "authority.sha256"):
        (EVIDENCE / "cli" / name).rename(AREA / name)
    shutil.copytree(INPUT / "checker", CHECKER)
    for name in ("program", "binding.json"):
        (CHECKER / name).chmod(0o400)
    return run_id


def checker():
    return prepare.checker(
        CHECKER,
        read(REPO / LOCK),
        read(REPO / "toolchain/compiler.lock.json")["compilerSha256"],
    )


def grant(identity, checked):
    """Same selection and sealed source map as prepare. Never issue or execute a grant."""
    config = read(EVIDENCE / "cli/operator.json")
    authority = AREA / "authority.json"
    plan = read(authority, identity["qualification"]["operator"])
    files = prepare.checksums(EVIDENCE / "proven.sha256")
    selected, rules, baseline = prepare.selection(files, probe.PROFILE)
    sealed = {key: files[source] for key, source in selected.items()}
    sealed.update({"checker/" + k: pin for k, pin in checked.items()})
    sources = {
        k.removeprefix(baseline + "/"): v
        for k, v in sealed.items()
        if k.startswith(baseline + "/")
    }
    require(
        config["application"] == plan["application"] == str(PROJECT)
        and config["authority"] == str(authority)
        and config["executable"] == str(WORK / prepare.CLI)
        and plan["private"] == str(AREA / "private")
        and plan["bundle"] == str(AREA / "bundle")
        and config["sha256"]
        == sha(authority)
        == (AREA / "authority.sha256").read_text().strip()
        and plan["active"] is True
        and plan["revision"] == SUBJECT
        and plan["rules"] == rules
        and plan["reviewed"] == sources
        and plan["bundleFiles"] == sealed,
        "unrelated or incomplete B15 grant",
    )
    return config


def review(run_id):
    """No patches, fallback authorization, receipt generation or candidate launch."""
    decision = probe.admission()
    config = prepare.read(EVIDENCE / "cli/operator.json")
    # Keep the absolute paths used by the original operator, including the grant path.
    require(
        config["application"] == str(PROJECT)
        and config["authority"] == str(AREA / "authority.json"),
        "unexpected grant path",
    )
    return probe.review_report(PROJECT, run_id, config, decision, prepare.read(COMMAND))


def positive(identity, run_id):
    checked = checker()
    config = grant(identity, checked)
    expected = identity["qualification"]
    observed = review(run_id)
    require(
        observed == read(EVIDENCE / "cli/qualification.json") == expected
        and probe.admission() == identity["decision"],
        "production decision differs",
    )
    directory = PROJECT / "out" / run_id
    anchor = AREA / "private/records" / (run_id + ".json")
    state = read(directory / "state.json")
    proof = state["proof"]
    primary = directory / prepare.relative(proof["executable"])
    with primary.open("rb") as stream:
        kind = stream.read(4)
    require(
        kind == b"\x7fELF"
        and sha(primary) == expected["elf"]
        and proof["receipt"] in state["checkerReceipts"]
        and checked["program"] != expected["elf"]
        and config["sha256"] == expected["operator"]
        and all(
            (directory / prepare.relative(name)).is_file()
            for name in state["checkerReceipts"]
        ),
        "unrelated checked ELF or decision",
    )
    for name in ("prove", "test", "mutate", "report"):
        command = read(EVIDENCE / "cli" / (name + ".json"))
        require(
            command["runId"] == run_id and command["exit"] == 0,
            "incomplete command " + name,
        )
    seal = checker_identity(read(REPO / LOCK), read(CHECKER / "binding.json"))
    traces = audit(directory, AREA / "private/checker", state, seal, observed)
    return {
        "production": observed,
        "checker": seal,
        "sessions": traces,
        "anchorSha256": sha(anchor),
        "primary": proof["executable"],
        "proof": proof["receipt"],
        "stateSha256": sha(directory / "state.json"),
        "files": len(read(anchor)["files"]),
        "command": sha(COMMAND),
    }
