"""Read-only runner for two-phase qualification. Runs the original release tools on their own tag."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import qualification as q
from common import (
    checksum,
    direct,
    fresh,
    hosted,
    local,
    read,
    require,
    sha,
    tree,
    write,
)

PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
CLEAN = {
    "PATH": PATH,
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_LAZY_FETCH": "1",
}
RELEASE = q.release


def authorize(role):
    job = hosted()
    origin = job["controller"]
    require(
        os.environ["GITHUB_REPOSITORY"] == RELEASE.trust.NAME
        and os.environ["GITHUB_REPOSITORY_ID"] == "1503483368"
        and os.environ["GITHUB_REPOSITORY_OWNER_ID"] == "2321124"
        and os.environ["GITHUB_REF"] == q.REF
        and os.environ["GITHUB_WORKFLOW_REF"] == f"{RELEASE.trust.NAME}/{q.FLOW}@{q.REF}"
        and os.environ["GITHUB_WORKFLOW_SHA"] == origin
        and os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_ACTOR"] == os.environ["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
        and os.environ["GITHUB_JOB"] == "replay"
        and bool(os.environ.get("GH_TOKEN")) == (role == "fetch")
        and not os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        and not os.environ.get("GITHUB_TOKEN")
        and q.git("rev-parse", "HEAD").decode().strip() == origin
        and not q.git("status", "--porcelain"),
        "require an independent authenticated operator submission",
    )
    ticket = q.verified(origin)
    work = Path(os.environ["RUNNER_TEMP"]) / "qualification"
    if role == "fetch":
        fresh(work)
        write(
            work / "controller.json",
            {"job": job, "ticketSha256": q.identity(ticket), "phase": ticket["phase"]},
        )
    else:
        stored = read(work / "controller.json")
        require(
            stored["ticketSha256"] == q.identity(ticket)
            and stored["job"]["controller"] == origin
            and stored["job"]["runId"] == job["runId"],
            "mixed replay or ticket",
        )
    return work, ticket, origin


def verify_live(ticket, records, published, timing=None):
    sdk = ticket["sdk"]
    expected = ticket["github"]
    references = q.spec(ticket)
    if "timing" in ticket:
        import recovery

        references.pop(recovery.KEY)
    require(
        q.completed(records, sdk) == references
        and published == ticket["published"]
        and RELEASE.review.reproduce.rows(records["jobs"]["jobs"], "name")
        == RELEASE.review.reproduce.rows(expected["jobs"]["jobs"], "name")
        and all(
            records["run"][key] == expected["run"][key]
            for key in (
                "id",
                "head_branch",
                "head_sha",
                "path",
                "run_attempt",
                "status",
                "conclusion",
                "event",
                "workflow_id",
                "created_at",
                "updated_at",
                "run_started_at",
            )
        ),
        "fresh API result disagrees with independently sealed release records",
    )
    if "timing" in ticket:
        require(timing, "missing separate timing provenance")
        recovery.unchanged(ticket, timing)
    else:
        require(timing is None, "unsolicited timing capture")


def fetch(work, ticket):
    """Only numeric immutable GitHub artifact identifiers are ever requested with credentials."""
    items = q.spec(ticket)
    received = fresh(work / "input")
    for marker in ("start", "finish"):
        records, public = q.live(ticket["sdk"])
        view = {"github": records, "publication": public}
        if "timing" in ticket:
            import recovery

            view["timing"] = recovery.live(ticket["timing"]["github"]["run"]["id"])
        verify_live(ticket, records, public, view.get("timing"))
        write(
            work / ("live-" + marker + ".json"),
            view,
        )
        if marker == "finish":
            break
        for role, ref in items.items():
            direct_id = ref["id"]
            require(RELEASE.trust.number(direct_id), "unexpected GitHub artifact")
            path = received / (str(direct_id) + ".zip")
            print("Authenticated source", role, direct_id, flush=True)
            with path.open("xb") as target:
                subprocess.run(
                    [
                        "gh",
                        "api",
                        f"repos/{RELEASE.trust.NAME}/actions/artifacts/{direct_id}/zip",
                    ],
                    stdout=target,
                    stdin=subprocess.DEVNULL,
                    check=True,
                )
            require(
                path.stat().st_size == ref["size_in_bytes"] and "sha256:" + sha(path) == ref["digest"],
                "changed observation archive",
            )
    for key, item in ticket["github"].items():
        write(received / (key + ".json"), item)
    if "timing" in ticket:
        write(received / "timing.json", ticket["timing"])
    for key, name in (("plan", "plan.json"), ("reviewSource", "review-source.txt")):
        q.write_once(received / name, ticket[key].encode())
    write(work / "input-hashes.json", tree(received))


def source_tree(folder, revision):
    q.inventory(q.object_id(revision))
    q.git("worktree", "add", "--quiet", "--detach", str(folder), revision)
    require(
        q.git("rev-parse", "HEAD", repo=folder).decode().strip() == revision
        and not q.git("status", "--porcelain", repo=folder),
        "require clean tag checkout",
    )
    return folder


def run(argv, repo, record, *, check=True):
    """Preserve stdout, stderr and the true process code including incomplete verdicts."""
    argv = list(map(os.fspath, argv))
    out = fresh(record)
    start = time.monotonic_ns()
    with (out / "stdout").open("xb") as stdout, (out / "stderr").open("xb") as stderr:
        code = subprocess.run(
            argv,
            check=False,
            cwd=repo,
            env=CLEAN,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
        ).returncode
    end = time.monotonic_ns()
    write(
        out / "result.json",
        {
            "argv": argv,
            "cwd": str(repo),
            "exit": code,
            "clock": "CLOCK_MONOTONIC",
            "startNs": start,
            "endNs": end,
            "elapsedNs": end - start,
            "stdout": sha(out / "stdout"),
            "stderr": sha(out / "stderr"),
        },
    )
    print(out.name, "exit", code, flush=True)
    if code:
        print((out / "stderr").read_bytes()[-2000:].decode(errors="replace"), flush=True)
        if check:
            raise subprocess.CalledProcessError(code, argv)
    return code


def transfer(work, ticket):
    """Call the approved public downloader twice, outside the credentialed step."""
    sdk = ticket["sdk"]
    approved = sdk["release"]["authority"]
    policy = approved["policy"]
    revision = sdk["identity"]["revision"]
    source = source_tree(work / "signer", revision)
    require(
        sha(source / RELEASE.trust.WORKFLOW) == approved["workflowSha256"]
        and all(
            sha(source / "release" / name) == sha(q.REPO / "release" / name)
            for name in RELEASE.PINNED_SCRIPTS
        ),
        "different installer or release workflow",
    )
    RELEASE.refresh(work, policy["trustedRootSha256"])
    logs = fresh(work / "logs")
    downloads = fresh(work / "public")
    for name in ("first", "second"):
        run(
            [
                source / "release/download.sh",
                sdk["release"]["tag"],
                RELEASE.trust.policy_fields(policy),
                str(policy["sequence"]),
                downloads / name,
            ],
            source,
            logs / ("download-" + name),
        )
    write(work / "public-hashes.json", tree(downloads))


def verify_signature(source, roots, manifest, bundle, profile, record):
    """Use public roots in an empty, disconnected network namespace with no GitHub credentials."""
    ref = profile["sourceRef"]
    argv = [
        "/usr/bin/env",
        "-i",
        "PATH=" + PATH,
        "HOME=" + str(record.parent),
        "GH_NO_UPDATE_NOTIFIER=1",
        "GH_PROMPT_DISABLED=1",
        "GH_TELEMETRY=0",
        "gh",
        "attestation",
        "verify",
        manifest,
        "--repo",
        RELEASE.trust.NAME,
        "--bundle",
        bundle,
        "--custom-trusted-root",
        roots,
        "--deny-self-hosted-runners",
        "--cert-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
        "--digest-alg",
        "sha256",
        "--signer-workflow",
        RELEASE.trust.NAME + "/" + RELEASE.trust.WORKFLOW,
        "--signer-digest",
        profile["signerRevision"],
        "--source-digest",
        profile["sourceRevision"],
        "--source-ref",
        ref,
        "--format",
        "json",
    ]
    run(argv, source, record)
    RELEASE.review.signature(
        read(record / "stdout"),
        {"file": manifest.name, "sha256": sha(manifest)},
        profile,
    )


def bind_signed(work, root, ticket):
    sdk = ticket["sdk"]
    expected = sdk["release"]
    info = sdk["identity"]
    source = work / "signer"
    roots = work / "trusted_root.jsonl"
    profile = expected["authority"]["policy"]
    require(
        sha(roots) == profile["trustedRootSha256"] == sha(root / "anchor/trusted_root.jsonl")
        and read(root / "publication/published.json") == ticket["published"]
        and sha(root / "anchor/anchor.json") == expected["anchorSha256"]
        and sha(root / "verified-release/verified.json") == expected["verifiedSha256"]
        and sha(root / "review/comparison.json") == expected["comparisonSha256"],
        "changed signer, verification result or public metadata",
    )
    signed = read(root / "verified-release/verified.json")
    comparison = read(root / "review/comparison.json")
    item = signed["subject"]
    require(
        signed["source"] == comparison["source"]
        and signed["source"]["revision"] == info["revision"]
        and item["sha256"] == expected["manifestSha256"]
        and signed["payload"][signed["bundle"]] == expected["bundleSha256"]
        and comparison["matched"]["assets"]["archive"]["sha256"] == sdk["archiveSha256"],
        "supplied SDK and signed bytes differ",
    )
    for folder in ("first", "second"):
        assets = root / folder / "assets"
        (work / "public" / folder).rename(assets)
        RELEASE.observe.public_files(assets, comparison, signed)
        verify_signature(
            source,
            roots,
            direct(local(assets, item["file"])),
            direct(local(assets, signed["bundle"])),
            profile,
            work / "logs" / ("verify-" + folder),
        )
    previous = parse_plan(ticket)["previousPolicy"]
    if previous:
        version = RELEASE.trust.policy_fields(previous)
        prior = root / "update/evidence/signatures/initial"
        name = f"proven-{version}-r{previous['sequence']}-{RELEASE.trust.PLATFORM}.manifest.json"
        subject = work / "logs" / name
        q.write_once(subject, direct(prior / "manifest.json").read_bytes())
        RELEASE.products.same_release(previous, read(subject))
        verify_signature(
            source,
            roots,
            subject,
            direct(prior / "sigstore.json"),
            previous,
            work / "logs/verify-previous",
        )


def parse_plan(ticket):
    return q.parse(ticket["plan"].encode())


def offline(work, control):
    """No executable, interpreter or path from a payload or observation is run by this controller."""
    require(
        os.getuid() != 0
        and not os.getenv("GH_TOKEN")
        and {name for _, name in socket.if_nameindex()} == {"lo"},
        "expected the isolated network namespace",
    )
    ticket = q.verified(control)
    require(
        q.identity(ticket) == read(work / "controller.json")["ticketSha256"],
        "different offline inputs",
    )
    source = direct(work / "signer", True)
    receipt = ticket["sdk"]["identity"]
    require(
        q.git("rev-parse", "HEAD", repo=source).decode().strip() == receipt["revision"]
        and not q.git("status", "--porcelain", repo=source)
        and tree(work / "input") == read(work / "input-hashes.json")
        and tree(work / "public") == read(work / "public-hashes.json"),
        "changed operator inputs",
    )
    for marker in ("start", "finish"):
        live = read(work / ("live-" + marker + ".json"))
        verify_live(ticket, live["github"], live["publication"], live.get("timing"))
    for name, value in ticket["github"].items():
        require(
            read(work / "input" / (name + ".json")) == value,
            "changed job, run or artifact census",
        )
    logs = work / "logs"
    root = work / "replay"
    check = [
        "/usr/bin/python3",
        "-IB",
        source / "toolchain/release/review.py",
        "--root",
        root,
    ]
    run(
        [
            "/usr/bin/python3",
            "-IB",
            source / "toolchain/release/collect.py",
            "--input",
            work / "input",
            "--out",
            root,
            "--run",
            str(receipt["run"]),
            "--attempt",
            str(receipt["attempt"]),
        ],
        source,
        logs / "import",
    )
    bind_signed(work, root, ticket)
    if "timing" in ticket:
        import recovery

        require(read(work / "input/timing.json") == ticket["timing"], "changed timing record")
        recovery.unpack(root, ticket)
        check = [
            "/usr/bin/python3",
            "-IB",
            HERE / "review.py",
            "--root",
            root,
            "--timing-control",
            control,
        ]
    run(check, source, logs / "inventory")
    pin = sha(root / "inventory.json")
    print("Inventory", pin, "requires separate review", flush=True)
    if ticket["phase"] == "inventory":
        require(not (root / "qualification.json").exists(), "unsolicited decision")
        return 0
    reviews = ticket["reviews"]
    approval = q.checked_reviews(reviews, ticket["reviewSha256"])
    require(checksum(approval["inventorySha256"]) == pin, "inventory changed since review")
    for path, text in sorted(reviews.items()):
        q.write_once(local(root, path), text.encode())
    code = run(
        [*check, "--review-sha256", ticket["reviewSha256"]],
        source,
        logs / "qualification",
        check=False,
    )
    if code in {0, 3}:
        decision = read(root / "qualification.json")
        pending = parse_plan(ticket)["previousPolicy"] is None
        require(
            code == (3 if pending else 0)
            and decision["status"] == ("NO_UPDATE_YET" if pending else "CANDIDATE_CROSS_CHECKED")
            and decision["inventorySha256"] == pin
            and decision["reviewSha256"] == ticket["reviewSha256"]
            and decision["archiveSha256"] == ticket["sdk"]["archiveSha256"],
            "unexpected qualification outcome",
        )
        print(decision["status"], sha(root / "qualification.json"), flush=True)
    return code


def isolate(work, control):
    return subprocess.run(
        [
            "/usr/bin/sudo",
            "-n",
            "/usr/bin/env",
            "-i",
            "PATH=" + PATH,
            "/usr/bin/unshare",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--propagation",
            "private",
            "/usr/bin/setpriv",
            "--reuid",
            str(os.getuid()),
            "--regid",
            str(os.getgid()),
            "--clear-groups",
            "--no-new-privs",
            "/usr/bin/env",
            "-i",
            *(f"{key}={value}" for key, value in CLEAN.items()),
            "/usr/bin/python3",
            "-IB",
            Path(__file__).absolute(),
            "offline",
            work,
            control,
        ],
        stdin=subprocess.DEVNULL,
        check=False,
    ).returncode


def export(work):
    """Small, explicit operator index. The checked input ZIPs and both public copies are separate."""
    target = fresh(work / "export")
    one_level = {
        "controller.json",
        "input-hashes.json",
        "public-hashes.json",
        "trusted_root.jsonl",
        "live-start.json",
        "live-finish.json",
    }

    def retain(path):
        if not path.exists():
            return
        direct(path)
        q.write_once(target / path.relative_to(work), path.read_bytes())

    for name in sorted(one_level):
        retain(work / name)
    for folder in ("input", "logs"):
        for path in sorted((work / folder).rglob("*")):
            if path.is_file() and path.suffix != ".zip":
                retain(path)
    root = work / "replay"
    for folder in (
        "",
        "first",
        "second",
        "comparison",
        "first/audit-transcript",
        "second/audit-transcript",
        "anchor",
        "review",
        "verified-release",
        "publication",
        "first/reviews",
        "second/reviews",
    ):
        for path in sorted((root / folder).glob("*")):
            if path.is_file():
                retain(path)
    for _, rel in (*RELEASE.review.families(True), ("supplement", "first/supplement")):
        base = root / rel
        retain(base / "checksums.txt")
        for path in (
            "distribution/result.json",
            "distribution/lane.json",
            "host.json",
            "result.json",
            "purpose/purpose-index.json",
            "actions.json",
            "controller.json",
            "exercise/observation.json",
            "exercise/result/capture/session.json",
            "standalone/observation.json",
            "samples/session.json",
            "signed-update/observations.json",
            "failure.log",
            "installed-verification.json",
            "download.json",
            "download.stdout",
            "download.stderr",
            "download-start",
            "download-end",
            "previous.json",
            "previous.stdout",
        ):
            retain(base / "evidence" / path)
    print("Export", write(target / "export.json", tree(target)), flush=True)


def main():
    os.umask(0o077)
    mode = sys.argv[1]
    if mode == "offline":
        return offline(direct(Path(sys.argv[2]), True), q.object_id(sys.argv[3]))
    require(mode in ("fetch", "transfer", "replay", "export"), "unknown replay step")
    work, ticket, control = authorize(mode)
    if mode == "fetch":
        fetch(work, ticket)
    elif mode == "transfer":
        transfer(work, ticket)
    elif mode == "replay":
        return isolate(work, control)
    else:
        export(work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
