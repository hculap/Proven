"""Single-fault controls on disposable copies only. Never amend the protected ledger."""

import secrets
import shutil
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from toolchain.actions import EvidenceError
from toolchain.ci.admission import require
from toolchain.cli import prepare
from toolchain.trials.judge.records import digest, encode, read, sha, strict

from . import consumer as c

MIXED = "incomplete or mixed accepted subject"
ADMISSION = "external snapshot review missing or stale"
CHECKER = "changed acceptance checker or binding"


def unique():
    # Observer calls have fresh IDs. These never purport to be new checker challenges.
    return {"observer": secrets.token_hex(16), "startNs": time.time_ns()}


@contextmanager
def exchange(base, path, replacement, backup):
    """No alias/hardlink handling, no mutation in place, no writes into the sealed input."""
    prepare.relative(path.relative_to(base).as_posix())
    before = sha(path)
    require(not backup.exists() and not backup.is_symlink(), "reused control storage")
    path.rename(backup)
    try:
        if isinstance(replacement, Path):
            prepare.direct(replacement)
            with path.open("xb") as target, replacement.open("rb") as source:
                shutil.copyfileobj(source, target)
        elif replacement is not None:
            with path.open("xb") as target:
                target.write(replacement)
        after = None if replacement is None else sha(path)
        require(
            before != after and (replacement is not None or not path.exists()),
            "ineffective control",
        )
        yield {
            "path": path.relative_to(base).as_posix(),
            "before": before,
            "fault": after,
        }
    finally:
        if path.exists():
            prepare.direct(path)
            path.unlink()
        backup.rename(path)
        require(sha(path) == before, "control restoration failed")


def observation(call, expected):
    record = unique()
    actual = call()
    require(actual == expected, "positive consumer changed or refused")
    return dict(record, stopNs=time.time_ns(), resultSha256=digest(encode(actual)))


def refusal(call, expected, base=c.WORK):
    try:
        call()
    except FileNotFoundError as e:
        require(
            isinstance(expected, Path) and e.filename == str(expected),
            "unrelated missing file " + str(e.filename),
        )
        return {
            "error": type(e).__name__,
            "missing": expected.relative_to(base).as_posix(),
        }
    except ValueError as e:
        kind = EvidenceError if expected in (ADMISSION, MIXED) else ValueError
        require(type(e) is kind and str(e) == expected, "unrelated failure " + str(e))
        return {"error": type(e).__name__, "reason": str(e)}
    raise AssertionError("fault permitted a qualifying result")


def run_case(name, layer, method, positive, edits, expected, ledger=None, base=c.WORK):
    before = observation(method, positive)
    fault = unique()
    with ExitStack() as stack:
        changes = [
            stack.enter_context(exchange(base, path, data, base / f"held-{i}"))
            for i, (path, data) in enumerate(edits.items())
        ]
        if ledger:
            directory, files = ledger
            # Prove this is exactly the one indicated ledger discrepancy. Do not repair the
            # anchor to expose a later error. The first rejection is the result we measured.
            wanted = dict(files)
            for path, data in edits.items():
                key = path.relative_to(directory).as_posix()
                if data is None:
                    del wanted[key]
                else:
                    wanted[key] = sha(path)
            require(
                wanted != files and prepare.snapshot(directory) == wanted,
                "uncontrolled discrepancy",
            )
        cause = refusal(method, expected, base)
        fault.update(stopNs=time.time_ns(), **cause)
    after = observation(method, positive)
    record = {
        "name": name,
        "layer": layer,
        "before": before,
        "fault": fault,
        "after": after,
        "changes": changes,
        "expected": (
            expected.relative_to(base).as_posix()
            if isinstance(expected, Path)
            else expected
        ),
    }
    print("observed", name, layer, cause, flush=True)
    return record


def changed_response(data, index):
    parts = data.decode("ascii").rstrip("\n").split(" ")
    parts[index] = "2" if parts[index] == "1" else "1"
    return (" ".join(parts) + "\n").encode()


def controls(positive):
    accepted = positive["production"]
    run_id = accepted["runId"]
    directory = c.PROJECT / "out" / run_id
    anchor = c.AREA / "private/records" / (run_id + ".json")
    grant = c.AREA / "authority.json"
    files = read(anchor)["files"]
    program = c.CHECKER / "program"
    binding = c.CHECKER / "binding.json"
    checker = c.checker()
    primary = directory / positive["primary"]
    for name, changes, cause in (
        ("checker-absent", {program: None}, program),
        ("binding-absent", {binding: None}, binding),
        ("checker-swapped", {program: primary}, CHECKER),
        ("binding-swapped", {binding: directory / "binding-audit.json"}, CHECKER),
        (
            "pair-swapped",
            {program: primary, binding: directory / "binding-audit.json"},
            CHECKER,
        ),
    ):
        yield run_case(name, "prepare.checker", c.checker, checker, changes, cause)

    def review():
        return c.review(run_id)

    ticket = c.EVIDENCE / "admission/ticket.json"
    swapped = c.INPUT / "negative/metadata/evidence/admission/ticket.json"
    for name, layer, changes, cause in (
        ("disposable-ticket", "probe.admission", {ticket: swapped}, ADMISSION),
        ("missing-ledger", "probe.review_report/anchor", {anchor: None}, anchor),
        ("missing-grant", "probe.review_report/authority", {grant: None}, grant),
        (
            "changed-grant",
            "probe.review_report/authority",
            {grant: encode(dict(read(grant), active=False))},
            MIXED,
        ),
        ("missing-command-result", "prepare.read", {c.COMMAND: None}, c.COMMAND),
        (
            "reversed-command-result",
            "probe.review_report/command",
            {c.COMMAND: encode(dict(read(c.COMMAND), decision="FAIL"))},
            MIXED,
        ),
        (
            "displaced-command-result",
            "probe.review_report/command",
            {c.COMMAND: c.EVIDENCE / "cli/prove.json"},
            MIXED,
        ),
    ):
        yield run_case(name, layer, review, accepted, changes, cause)

    def protected(name, path, changed):
        return run_case(
            name,
            "probe.review_report/ledger",
            review,
            accepted,
            {path: changed},
            MIXED,
            (directory, files),
        )

    # review_report reads the report before it compares the directory ledger.
    # Require that exact read to fail, and still measure the one missing entry.
    report = directory / "report.json"
    yield run_case(
        "missing-report",
        "probe.review_report/report",
        review,
        accepted,
        {report: None},
        report,
        (directory, files),
    )
    yield protected("swapped-elf", primary, program)
    traces = positive["sessions"]
    by_key = {row["file"]: (directory / row["file"]).parent for row in traces}
    roles = {
        "authorize": by_key[traces[0]["file"]],
        "prove": by_key[positive["proof"]],
        "strict": by_key[traces[-1]["file"]],
    }
    for phase, path in roles.items():
        other = roles["authorize" if phase == "strict" else "strict"]
        for file in ("receipt.json", "final.json", "stdout"):
            tag = phase + "-" + file.replace(".json", "")
            yield protected(tag + "-absent", path / file, None)
            yield protected(tag + "-swapped", path / file, other / file)
    strict_dir = roles["strict"]
    data = (strict_dir / "stdout").read_bytes()
    # Validly consumed responses of the same phase must not be interchangeable either.
    peer = next(
        by_key[r["file"]]
        for r in traces
        if r["receipt"]["stage"] == "prove"
        and r["file"] != positive["proof"]
        and r["bound"]
        == next(p["bound"] for p in traces if p["file"] == positive["proof"])
    )
    yield protected("prove-replayed", roles["prove"] / "stdout", peer / "stdout")
    for name, changed in (
        ("truncated", data[:-1]),
        ("empty", b""),
        ("duplicated", data + data),
        ("different-stage", changed_response(data, 1)),
        ("different-nonce", changed_response(data, 2)),
        ("different-request", changed_response(data, 3)),
        ("negative-result", changed_response(data, 4)),
    ):
        yield protected("strict-" + name, strict_dir / "stdout", changed)
    yield protected("strict-stderr", strict_dir / "stderr", b"unusable response\n")
    yield protected(
        "strict-exit",
        strict_dir / "process.json",
        encode(dict(read(strict_dir / "process.json"), exit=1)),
    )
    yield protected("strict-mapping", strict_dir / "identities.json", None)
    yield protected("strict-parent", directory / f"strict/{strict_dir.name}.json", None)
    state = directory / "state.json"
    recorded = read(state)
    yield protected(
        "all-receipts-dropped", state, encode(dict(recorded, checkerReceipts=[]))
    )
    yield from post_qualification(
        c.WORK, directory, roles["prove"], strict_dir, accepted, traces[-1]["bound"]
    )


def post_qualification(base, directory, peer, session, accepted, bound):
    """Call the subsequent production reader directly without refreshing any file digest."""
    report = directory / "report.json"
    pin = accepted["receipt"]["record"]
    elf = accepted["elf"]

    def consume():
        return strict(directory, read(report), pin, "inventory", elf)

    def verify(name, target, replacement, expected):
        return run_case(
            "post-" + name,
            "records.strict",
            consume,
            bound,
            {target: replacement},
            expected,
            base=base,
        )

    message = "wrong or incomplete consumed strict transcript"
    for filename in ("receipt.json", "stdout", "final.json", "invocation.json"):
        target = session / filename
        source = peer / filename
        tag = filename.removesuffix(".json")
        yield verify(tag + "-absent", target, None, target)
        reason = "changed final.json" if filename == "final.json" else message
        yield verify(tag + "-swapped", target, source, reason)
    data = (session / "stdout").read_bytes()
    for key, index in (("stage", 1), ("nonce", 2), ("request", 3), ("deny", 4)):
        yield verify(key, session / "stdout", changed_response(data, index), message)
    link = directory / "strict" / (session.name + ".json")
    yield verify("strict-absent", link, None, link)
    changed = read(link)
    changed["receipt"] = (peer / "receipt.json").relative_to(directory).as_posix()
    yield verify(
        "strict-receipt",
        link,
        encode(changed),
        "different approved strict scope or ELF",
    )
    displaced = read(report)
    displaced["checks"]["checkerReceipt"] = changed["receipt"]
    yield verify("report-receipt", report, encode(displaced), "changed final.json")
    displaced = read(report)
    displaced["inputs"]["files"]["authority/checker/binding.json"] = elf
    yield verify("checker", report, encode(displaced), "wrong checker, stage or result")
