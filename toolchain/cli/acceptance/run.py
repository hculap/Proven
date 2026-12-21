"""T11 and T12 qualification. Run only inside the isolated operator guest.

Run from out/build immediately after test and mutate on a sealed primary.
Use python3 -IB <repo>/toolchain/cli/acceptance/run.py inventory <run-id>.
For B15, use this invocation on the protected grant before strict reporting.
python3 -IB <repo>/toolchain/cli/acceptance/run.py inventory-ci <run-id>
The primary keeps all twelve roles. Only the diagnostic copies use the
standalone schedule. The outer controller handles T01 and T02 separately.
Preserve <private>/outside/<run-id> before moving the prepared grant.
The raw archives include commands, separated streams, grants, snapshots,
launch traces, independent verifier responses and the trusted input hashes.
Every file is indexed and read back before deleting an expanded scratch copy.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
from capture import (
    BASE_ENV,
    BIN,
    REPO,
    STRACE,
    WORK,
    baseline,
    compact,
    copy,
    digest,
    direct,
    identifier,
    key,
    measured_tools,
    put,
    qualification,
    read,
    require,
    save,
    sha,
    snapshot,
    verified_review,
)

verified_review()
from negative import Rejections
from pilots import remove_scratch
from workflow import Workflow

ZSTD = Path("/usr/bin/zstd")


def pack(source, destination, *, required=None):
    """Retain a lossless raw archive and verify every file after compression."""
    files = snapshot(source)
    require(files, "empty observation archive")
    if required is not None:
        require(required.items() <= files.items(), "missing or changed T12 report attachment")
    destination.parent.mkdir(exist_ok=True, parents=True)
    with (
        destination.open("xb") as target,
        subprocess.Popen(
            [ZSTD, "-3", "-q", "-c"], env=BASE_ENV, stdin=subprocess.PIPE, stdout=target
        ) as proc,
    ):
        with proc.stdin, tarfile.open(fileobj=proc.stdin, mode="w|", dereference=True) as tar:
            for name in sorted(files):
                tar.add(direct(source / key(name)), arcname=name, recursive=False)
        require(proc.wait(timeout=180) == 0, "archive compressor failed")
    actual = {}
    with subprocess.Popen(
        [ZSTD, "-dqc", "--", destination], env=BASE_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE
    ) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for item in tar:
                require(
                    item.isreg() and not item.issparse() and item.name not in actual, "non-file archive entry"
                )
                with tar.extractfile(item) as f:
                    actual[key(item.name)] = hashlib.file_digest(f, "sha256").hexdigest()
        while data := proc.stdout.read(65536):
            require(not any(data), "unexpected bytes after archive")
        require(
            proc.wait(timeout=180) == 0 and files == actual == snapshot(source),
            "raw evidence archive failed verification",
        )
    save(destination.with_name(destination.name + ".files.json"), files)
    return sha(destination)


def remove_archived(source, owner):
    require(source.parent == owner and direct(source, True), "not an archived operator scratch folder")
    for path, _, _ in os.walk(source, topdown=False):
        direct(Path(path), True).chmod(0o700)
    shutil.rmtree(source)


def preserve_links(slot, label, failures):
    """Preserve the exact inert escape offer without following its link."""
    seen = {}
    for path, folders, files in os.walk(direct(slot, True), followlinks=False):
        for name in folders + files:
            offered = Path(path) / name
            if offered.is_symlink():
                target = os.readlink(offered)
                relative = key(offered.relative_to(slot).as_posix())
                require(
                    label in ("policy-escape-symlink", "json-report.escape")
                    and relative.startswith("project/out/")
                    and target == str(slot / "project/api.toml")
                    and not seen,
                    "unexpected link in case output",
                )
                seen[relative] = target
                save(failures / (label + ".links.json"), seen)
                offered.unlink()


def timeout_observations(records, destination):
    """Keep the original deadline observation even if the pilot tree is unsafe to pack."""
    paths = [
        "cli/timeout-calibration.json",
        "policy/captures/timeout/capture.json",
        "policy/captures/timeout/failure.log",
    ]
    for name in (
        "request.json",
        "stdout",
        "stderr",
        "observed.json",
        "observer.json",
        "launch.trace",
        "launches.json",
        "checker-processes.json",
        "worker-threads.json",
    ):
        paths.append("cli/commands/prove.timeout.json/" + name)
    for name in paths:
        # These are fixed observer paths. Never look up a path named by a
        # transcript, a launch trace or the interrupted application's slot.
        path = records
        parts = Path(name).parts
        try:
            for part in parts[:-1]:
                path = direct(path / part, True)
            path = direct(path / parts[-1])
        except FileNotFoundError:
            # Interruption can precede any of these writes.
            continue
        require(path.lstat().st_nlink == 1, f"shared observation {name}")
        copy(path, destination / name)


def incident(root, destination, why, *, crash):
    """Make failures visible outside retained private receipts.

    Ordinary failed stages have fully indexed archives in private/outside.
    A crash can interrupt that process. Keep a direct tree or a refusal
    with the available observer logs. Neither path issues a receipt.
    """
    destination.mkdir(parents=True, mode=0o700)
    put(destination / "reason.log", why.encode())
    try:
        if not root.is_symlink() and not root.exists():
            return
        records = direct(root, True) / "observations"
        if records.is_symlink() or records.exists():
            direct(records, True)
            paths = [records / "summary.json", records / "parent.json"]
            for folder in sorted(records.iterdir()):
                require(not folder.is_symlink(), "indirect observation")
                if folder.is_dir():
                    if folder.name == "failures":
                        paths.extend(sorted(folder.glob("*.log")))
                    paths.extend([folder / "verified.stdout", folder / "verified.stderr"])
            for path in paths:
                if path.is_symlink() or path.exists():
                    require(path.lstat().st_nlink == 1, "shared observation")
                    copy(path, destination / path.relative_to(records))
            if crash:
                timeout_observations(records, destination)
        # Only Operator.call knows whether an escape control was deliberately
        # installed. A crash alone never authorizes removing any link.
        archive = crash and snapshot(root)
    except (OSError, ValueError) as exc:
        if not crash:
            raise
        put(destination / "archive-refused.log", f"{type(exc).__name__}: {exc}\n".encode())
        return
    if archive:
        pack(root, destination / "observer-crash.tar.zst")


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


class Operator:
    def __init__(self, parent, project, profile):
        self.parent_id = identifier(parent)
        self.project = identifier(project)
        self.parent, self.template, self.state, self.anchor = baseline(project, parent)
        self.qualification = qualification(project, self.template, self.state, self.anchor)
        measured_tools(WORK / "evidence/guest-image.jsonl", self.template, {STRACE, ZSTD})
        self.outside = self.parent / "private/outside" / parent
        self.root = WORK / "qualify" / self.project / parent
        self.root.mkdir(parents=True, mode=0o700)
        self.records = self.root / "observations"
        self.records.mkdir(mode=0o700)
        self.errors = []
        self.started = time.monotonic_ns()
        review = verified_review()
        self.inputs = {
            "runId": parent,
            "project": project,
            "profile": profile,
            "revision": self.template["revision"],
            "elfSha256": self.state["proof"]["identity"],
            "authoritySha256": sha(self.parent / "authority.json"),
            "inputsSha256": digest(compact(self.state["inputs"])),
            "filesSha256": digest(compact(self.anchor["files"])),
            "cliSha256": sha(BIN),
            "straceSha256": sha(STRACE),
            "zstdSha256": sha(ZSTD),
            "controllerSha256": sha(WORK / "evidence/proven.sha256"),
            "trialReviewSha256": digest(review),
        }
        if self.qualification is not None:
            self.inputs["qualification"] = self.qualification
        require(
            read(Path(self.template["bundle"]) / key(self.template["rules"]))["profile"] == profile,
            "parent workflow profile does not match the grant",
        )
        for test in ("T11", "T12"):
            destination = self.outside / test
            require(
                not destination.exists() and not destination.is_symlink(), "cannot reuse old external records"
            )
        save(self.records / "parent.json", self.inputs)
        put(self.records / "trial-review.md", review)
        self.workflow = Workflow(self, profile)
        self.policy = None
        self.scores = {}

    def compact(self):
        # Pilot raw evidence can exceed free runner storage if left
        # expanded throughout the matrix. Retain the successful bases
        # until static edits and the two independent checks finish.
        source = self.records / "pilots"
        for area in sorted(source.glob("*")):
            if area.name in {"json", "text"} or not (area / "identity-final.json").exists():
                continue
            pack(area, self.records / "frozen" / (area.name + ".tar.zst"))
            remove_archived(area, source)

    def call(self, label, fn, *args):
        began = time.monotonic_ns()
        print("observing", label, flush=True)
        try:
            result = fn(*args)
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            IndexError,
            StopIteration,
            OSError,
            RuntimeError,
            tarfile.TarError,
            subprocess.SubprocessError,
        ) as exc:
            self.errors.append(label)
            put(self.records / "failures" / (label + ".log"), traceback.format_exc().encode())
            print("failed", label, type(exc).__name__, str(exc)[:240], flush=True)
            slot = self.root / "slot"
            if slot.exists():
                # Never remove a failed case until its retained direct files
                # have been authenticated after compression.
                preserve_links(slot, label, self.records / "failures")
                pack(slot, self.records / "failures" / (label + ".tar.zst"))
                remove_scratch(slot, self.root)
            result = None
        self.compact()
        save(
            self.records / "timings" / (label + ".json"),
            {"startNs": began, "finishNs": time.monotonic_ns(), "failed": label in self.errors},
        )
        return result

    def assess(self):
        w = self.workflow
        self.call("positive-text", w.primary, "text")
        self.call("positive-json", w.primary, "json")
        if len(w.positives) == 2:
            self.policy = self.call("baseline", Rejections, self)
            if self.policy:
                for view in ("text", "json"):
                    self.call("branches-" + view, w.branch_cases, view)
                    self.call("reviewed-" + view, w.reviewed_cases, view, self.policy.trial)
                self.call("priorities", w.simultaneous)
                for command in ("test", "report"):
                    self.call("conflict-" + command, self.policy.conflict, command)
                self.call("static", self.policy.inert)
                self.scores["T11"] = self.call("T11-verifier", self.policy.verify)
        self.scores["T12"] = self.call("T12-verifier", w.verify)
        again = baseline(self.project, self.parent_id)
        require(
            again == (self.parent, self.template, self.state, self.anchor)
            and qualification(self.project, *again[1:]) == self.qualification,
            "the primary review or evidence changed",
        )
        return not self.errors and all(self.scores.get(t) for t in ("T11", "T12"))

    def export(self, normal):
        summary = {
            "inputs": self.inputs,
            "failedStages": self.errors,
            "complete": normal,
            "elapsedNs": time.monotonic_ns() - self.started,
            "verified": self.scores,
        }
        save(self.records / "summary.json", summary)
        if not normal:
            incident(
                self.root,
                self.incident,
                "Incomplete qualification. See private/outside and failure logs.\n",
                crash=False,
            )
        # Full workflows include the truthful negative setup observations.
        # T11's complementary archive carries its captures and traces.
        group = self.records / "policy"
        tar11 = self.outside / "T11" / "policy.tar.zst"
        if group.exists() and snapshot(group):
            pack(group, tar11)
            remove_archived(group, self.records)
        archive = pack(
            self.records, self.outside / "T12" / "workflows.tar.zst",
            required=self.workflow.report_files,
        )
        for test in ("T11", "T12"):
            dest = self.outside / test
            save(dest / "summary.json", summary)
            save(
                dest / "link.json",
                {
                    "runId": self.parent_id,
                    "workflowArchiveSha256": archive,
                    "policyArchiveSha256": sha(tar11) if tar11.is_file() else None,
                },
            )
            scores = self.scores.get(test)
            # A failed independent case invalidates only its suite. Protect
            # both on a changed anchor or incomplete operator execution.
            failed = any(self.affects(label, test) for label in self.errors)
            passed = bool(scores and not failed and (normal or self.errors))
            reason = (
                (
                    "All independent policy captures matched their approved edits and classifications."
                    if test == "T11"
                    else "Both CLI workflows and all independent error checks matched."
                )
                if passed
                else "Qualification incomplete or rejected. See summary and preserved raw failures."
            )
            receipt = {
                "id": test,
                "runId": self.parent_id,
                "revision": self.template["revision"],
                "inputsSha256": self.inputs["inputsSha256"],
                "elfSha256": self.inputs["elfSha256"],
                "passed": passed,
                "complete": passed,
                "reason": reason,
                "logs": snapshot(dest),
            }
            save(dest / "result.json", receipt)
            print(test, receipt["passed"], sha(dest / "result.json"), flush=True)
        remove_archived(self.records, self.root)

    @staticmethod
    def affects(label, test):
        if label.startswith(("policy-", "conflict-", "static", "T11-")):
            return test == "T11"
        if label.startswith(("priority.", "priorities", "T12-")) or label in {
            "text-open",
            "text-failed",
            "text-survived",
            "json-failed",
            "json-unproved",
            "json-unknown",
            "json-truncation",
            "json-report.escape",
            "json-report.working",
        }:
            return test == "T12"
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("project")
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=["base", "extension"], default="base")
    parser.add_argument(
        "--collect-failure",
        action="store_true",
        help="Retain unfinished scratch after operator termination. Does not issue a receipt.",
    )
    args = parser.parse_args()
    os.umask(0o077)
    require(
        Path.cwd() == WORK and os.geteuid() != 0 and os.statvfs(REPO).f_flag & os.ST_RDONLY,
        "requires the offline operator guest",
    )
    location = Path(identifier(args.project)) / identifier(args.run_id)
    root = WORK / "qualify" / location
    destination = direct(WORK / "evidence/cli", True) / "acceptance-incident" / location
    if args.collect_failure:
        if not destination.exists():
            incident(
                root,
                destination,
                "Operator did not return normally. Inspect its outer process log.\n",
                crash=True,
            )
        return 5
    require(not destination.exists() and not root.exists(), "cannot overwrite previous observer data")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        op = Operator(args.run_id, args.project, args.profile)
        op.incident = destination
        normal = bool(op.assess())
        op.export(normal)
    except BaseException:
        if destination.exists():
            destination = destination / "interrupted-export"
        incident(root, destination, traceback.format_exc(), crash=True)
        raise
    return 0 if normal else 5


if __name__ == "__main__":
    sys.exit(main())
