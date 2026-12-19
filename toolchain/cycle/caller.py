"""Offline repeat of the independent M1 proof, caller and M-EXACT audit."""

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import actions
from toolchain.actions import require, sha
from toolchain.cycle.rejection import theorem_failure
from toolchain.m0 import library, warm
from toolchain.m0.classify import metrics
from toolchain.m0.experiment import module_files
from toolchain.m0.library import WORK, read
from toolchain.m1.verify import controls, MODEL, WITNESSES


def check(review):
    identity = read(HERE / "inventory.lock.json")
    require(
        sha(review / "checksums.txt") == identity["checksumsSha256"], "wrong archive"
    )
    library.checked_files(review)
    log = review / "evidence/m1"
    m = read(log / "observations.json")
    lock = read(REPO / "toolchain/library.lock.json")
    require(
        m["runId"] == identity["runId"]
        and m["compiler"] == identity["compilerSha256"] == lock["compilerSha256"],
        "different run",
    )
    require(
        m["oracle"] == MODEL == sha(REPO / "tests/wire/oracle.py")
        and m["witnesses"] == WITNESSES == sha(log / "witnesses.json"),
        "oracle drift",
    )
    witness = read(log / "witnesses.json")["M-EXACT"]
    require(
        witness["before"] == [10, 4]
        and witness["request"] == dict(id=1, quantity=3)
        and witness["expected"]["stock"] == [7, 4]
        and witness["mutantStock"] == [10, 4]
        and witness["violatedEquality"] == dict(left=13, right=10),
        "missing arithmetic witness",
    )
    with tempfile.TemporaryDirectory() as d:
        expected = Path(d)
        controls(expected, expected)
        for name in ("app", "faulty", "repeat"):
            require(
                module_files(expected / name) == module_files(log / "inputs" / name),
                "changed package " + name,
            )
            require(
                sha(log / name / "build.log") == m["checks"][name]["log"], "unbound log"
            )
            if name != "app":
                require(
                    sha(log / (name + ".diff")) == sha(expected / (name + ".diff")),
                    "wrong diff",
                )
    invocations = {}
    for name in ("app", "repeat"):
        program = log / name
        worker = WORK / "evidence/m1" / name
        ref = m["checks"][name]
        receipt = actions.audit(
            log / "inputs",
            program,
            f"//{name}:inventory",
            m["compiler"],
            original=(WORK / "external", worker),
        )
        require(receipt == warm.check_inputs(lock, program), "binding mismatch")
        require(
            ref["invocationId"] == receipt["invocationId"]
            and ref["elf"] == receipt["archivedSha256"],
            "reused build",
        )
        require(
            read(program / "execute.command.json")
            == dict(
                argv=[str(worker / "program")],
                cwd=str(worker),
                stdinSha256=None,
                timeoutSeconds=8,
            ),
            "wrong executable launched",
        )
        execution = metrics(program, "execute", 0)
        require(
            execution["start"] >= read(program / "build.metrics.json")["end"]
            and (program / "execute.exit").read_text().strip() == "0",
            "caller failure",
        )
        invocations[name] = receipt["invocationId"]
    require(
        m["checks"]["repeat"]["elf"] == m["checks"]["app"]["elf"], "mismatched control"
    )
    invocations["faulty"] = theorem_failure(
        log / "inputs",
        log / "faulty",
        WORK / "evidence/m1/faulty",
        "//faulty:inventory",
        lock,
    )
    require(len(set(invocations.values())) == 3, "reused invocation")
    raw = (log / "faulty/build.log").read_text()
    require(
        re.findall(r"^error: .*", raw, re.M)
        == ["error: `reserve` has goals that its tactic doesn't prove"],
        "not an isolated proof rejection",
    )
    goal = "returns-then-id-eq1-clause-balance"
    statement = "⟦specs.Balance s r result⟧ where s = args.s, r = args.r, result = { decision = Reservation-make-Reserved { id = args.r.id; reserved = args.r.quantity; available = args.s.a; }; next = { a = args.s.a; b = args.s.b; }; }"
    require(
        re.findall(r"^ +goal (.*)$", raw, re.M) == [goal + ", line 44 : " + statement],
        "balance not identified",
    )
    require(
        "at `known.args.r.id` = `1`, `known.args.r.quantity` = `1`, `known.args.s.a` = `1`, `known.args.s.b` = `0`"
        in raw,
        "unrecognized counterexample",
    )
    provenance = read(review / "evidence/upstream/reuse.json")
    measured = warm.provenance(lock, review / "evidence/upstream/spawns.json")
    measured["lockSha256"] = sha(REPO / "toolchain/library.lock.json")
    require(measured == provenance, "different library input history")
    return dict(
        control="PASS",
        baseline="PASS",
        mutant="M-EXACT",
        status="KILLED",
        goal=goal,
        operationId="reserve",
        propertyId="V03",
        statement=statement,
        revision=identity["commit"],
        runId=m["runId"],
        compiler=m["compiler"],
        executable=m["checks"]["app"]["elf"],
        checksumsSha256=identity["checksumsSha256"],
        invocations=invocations,
        witness=witness,
        verifierExample=dict(
            stock=[1, 0], id=1, quantity=1, expectedStock=[0, 0], mutantStock=[1, 0]
        ),
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("review", type=Path)
    print(
        json.dumps(
            check(cli.parse_args().review), indent=2, sort_keys=True, ensure_ascii=False
        )
    )
