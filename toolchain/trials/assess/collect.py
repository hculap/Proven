"""Authenticate a completed hosted assessment without executing any archived bytes."""

import argparse
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

from toolchain.ci.admission import git
from toolchain.trials.assess import binding, custody, ticket
from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.judge.comparison import decision
from toolchain.trials.judge.records import direct, exact, read, sha


def approved(path, expected, trial):
    package = read(path, expected)
    exact(package, "assignment control sha256")
    doc = package["assignment"]
    require(
        identity(package) == expected
        and identity(doc) == package["sha256"]
        and doc["source"] == git("rev-parse", "HEAD").decode().strip()
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use the independent ticket pin and clean reviewed operator revision",
    )
    ticket.verify(doc)
    ticket.check_commit(package["control"], doc)
    row = binding.select(doc, trial, "primary")
    with tempfile.TemporaryDirectory() as work:
        _, config = ticket.stage(Path(work) / "pinned", doc, trial)
        measured = read(config, row["configSha256"])
    return package["control"], doc, row, measured


def ref(relative, file):
    return {"path": direct(file).relative_to(relative).as_posix(), "sha256": sha(file)}


def compare(evidence, prior, info, primary, current):
    reference, previous = prior
    acquisition = read(evidence / "reference.json")
    require(
        {**acquisition, "compact": primary["compact"], "retained": primary["retained"]}
        == primary
        and acquisition["compact"] is False
        and acquisition["retained"] == acquisition["bytes"]
        and info["workspace"] != reference["workspace"]
        and info["publication"]["runId"] != reference["publication"]["runId"]
        and info["publication"]["strictRecordSha256"]
        != reference["publication"]["strictRecordSha256"]
        and binding.trace(evidence, "compare") == 0,
        "foreign or repeated clean acquisition",
    )
    pair = evidence / "operator/comparison.json"
    pin = sha(pair)
    require(
        pin == sha(evidence / "compare/stdout") == info["comparisonSha256"]
        and canonical(decision(previous)) == canonical(decision(current))
        and previous.generated == current.generated
        and previous.source == current.source
        and previous.report["inputs"]["files"] == current.report["inputs"]["files"]
        and previous.binding["seal"]["elf"] == current.binding["seal"]["elf"],
        "different authenticated replay inputs, generated outputs, decisions or binary",
    )
    expected = {
        "format": "proven.reproduction.v1",
        "original": previous.binding,
        "clean": current.binding,
        "generated": current.generated,
        "decision": decision(current),
        "differentExecutable": False,
    }
    require(
        canonical(read(pair)) == canonical(expected), "substituted external comparison"
    )
    return pin


def links(relative, folder, strict, evidence):
    return {
        "plan": ref(relative, evidence / "operator/post/plan.json"),
        "observation": ref(relative, evidence / "observe/stdout"),
        "report": ref(relative, folder / "report.json"),
        "strict": ref(relative, strict),
    }


def completed(root, data, doc, row, cfg, role, relative, primary=None):
    info, current, strict = custody.inspect(root, data, doc, cfg, row, role)
    evidence = root / "evidence"
    post = links(relative, current.root, strict, evidence)
    prior = reference = pin = None
    if role == "replay":
        first, old_run, old_strict, primary_meta = primary
        prior = first
        pin = compare(evidence, (prior, old_run), info, primary_meta, current)
        if row["task"] == "AI10":
            reference = {
                "comparison": ref(relative, evidence / "operator/comparison.json"),
                "report": ref(relative, old_run.root / "report.json"),
                "strict": ref(relative, old_strict),
            }
    oracle = None
    if info["status"] == "OBSERVED":
        expected = binding.request(
            doc, row, cfg, info["publication"], info["workspace"], prior, pin
        )
        require(
            canonical(expected) == canonical(read(evidence / "operator/judge.json"))
            and binding.judged(evidence, expected)["status"] == "PASS",
            "mismatched or unavailable evaluator result",
        )
        result = evidence / "output/judge/result.json"
        require(info["oracleSha256"] == sha(result), "different frozen oracle receipt")
        oracle = {
            "request": ref(relative, evidence / "operator/judge.json"),
            "result": ref(relative, result),
            "plan": post["plan"],
            "bundle": None,
            "reference": reference,
        }
    return {
        "status": info["status"],
        "post": post,
        "oracle": oracle,
    }, (info, current, strict, data)


def collect(args):
    control, doc, row, measured = approved(args.ticket, args.ticket_sha256, args.trial)
    replay = row["replay"] and not args.primary_only
    roles = binding.ROLES if replay else ("primary",)
    relative = args.relative_to or args.out
    direct(args.out.parent, True)
    require(
        args.out.is_absolute() and args.out.is_relative_to(relative),
        "bad evidence root",
    )
    args.out.mkdir(mode=0o700)
    direct(relative, True)
    support = {}
    primary = None
    stages = {}
    outcome = None
    for role in roles:
        dst = args.out / role
        cfg = binding.assignment(doc, row["trial"], role, measured)
        data = custody.acquire(
            args.run,
            control,
            doc,
            row["trial"],
            role,
            dst,
            compact=not args.full,
            keep_raw=args.keep_raw,
        )
        raw, evidence = dst / "raw", dst / "raw/evidence"
        support["worker" if role == roles[-1] else "referenceWorker"] = ref(
            relative, dst / "authenticated.json"
        )
        support[role + "Inventory"] = ref(relative, raw / "checksums.txt")
        if data["worker"]["conclusion"] != "success":
            # Never upgrade an incomplete or rejected job using a partial positive file.
            candidates = [
                "output/judge/result.json",
                "compare/stderr",
                "inspect/stderr",
                "observe/stderr",
                "run-error.log",
                "fetch-error.log",
                "rust/build.log",
            ]
            for name in candidates:
                path = evidence / name
                if path.is_file() and path.stat().st_size:
                    support["testLog"] = ref(relative, path)
                    break
            stages[role] = {
                "status": "UNAVAILABLE",
                "conclusion": data["worker"]["conclusion"],
            }
            outcome = {"status": "UNAVAILABLE", "post": None, "oracle": None}
            break
        outcome, current = completed(raw, data, doc, row, cfg, role, relative, primary)
        if role == "primary":
            primary = current
        stages[role] = outcome
    if row["replay"] and not replay and outcome["status"] != "UNAVAILABLE":
        outcome = {**outcome, "status": "REFERENCE_ONLY"}
    index = {
        "format": "proven.assessment.collection.v1",
        "scope": "WORKER_EVIDENCE_ONLY",
        "control": control,
        "ticketSha256": args.ticket_sha256,
        "run": args.run,
        "trial": row["trial"],
        "task": row["task"],
        "arm": row["arm"],
        "measurementSha256": row["measurementSha256"],
        "planSha256": row["planSha256"],
        "support": support,
        "stages": stages,
        **outcome,
    }
    write_once(args.out / "index.json", canonical(index))
    return {
        "indexSha256": identity(index),
        "status": index["status"],
        "scope": index["scope"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ticket", type=Path, required=True)
    parser.add_argument("--ticket-sha256", required=True)
    parser.add_argument("--trial", required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--relative-to", type=Path, help="absolute ledger parent for evidence links"
    )
    parser.add_argument(
        "--primary-only",
        action="store_true",
        help="collect a pending reference without awarding paired credit",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="retain the entire uncompressed evidence tree",
    )
    parser.add_argument(
        "--keep-raw",
        action="store_true",
        help="also retain each full compressed tar.zst",
    )
    args = parser.parse_args()
    result = collect(args)
    sys.stdout.buffer.write(canonical(result))
    return 0 if result["status"] == "OBSERVED" else 6


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
