"""Read selected immutable records. No extraction to disk and no application imports."""

import hashlib
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

Q = "50617985259"
M = "50619920740"
SUBJECT = "33b8dca9e389ad17a91be17f26c852e53cca5742"
PARENT = "p-f821fa47b66391ab9a17d9cfc5f31b7a"
SOURCE_EXE = "68fdf9b6d92efe191a8a0463a425ca84c4e2683b6130e4c274f0e580fedd45c7"
SDK = "64916fd78fb5caae1594e6f947affdd383a748bf"
INSTALLED = "da8dbb441143f9e4e26e4778d870b640e3296cd9fc2ae0eab7f3a973b158c77b"
MEASUREMENT = "815eb815369f20d954f302eb5b4b6156d639fc58d3ef3aa1dc64c0d1923cdc0c"
MCP_LEDGER = "bb1bee3061380cd08500fdec0557228ab860374dfdf9902cfae9b49424f1113f"
MCP_SUMS = "3275825794d97e863049c45b59644481e58e358b80982aeea6805ddd1fd260b0"
STUDY = "d64b77a91b0f55261c5ace12dc2f2d2084240e4133caa4d778583ad9f46efd66"
SCHEDULE = "01230c377736cd95c261f2b845a87d92aac6b06c7556555188908c73b3ec4217"
MiB = 1 << 20


class Mismatch(ValueError):
    """Emit controlled finding labels, never arbitrary transcript content."""


def need(test, label):
    if not test:
        raise Mismatch(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    out = dict(pairs)
    need(len(pairs) == len(out), "duplicate JSON key")
    return out


def decode(data):
    def invalid(_):
        raise Mismatch("non-finite JSON")

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def lines(data):
    return [decode(line) for line in data.splitlines()]


def relative(name):
    need(
        type(name) is str
        and name
        and not name.startswith("/")
        and "\\" not in name
        and not set(name.split("/")) & {"", ".", ".."},
        "unsafe artifact path",
    )
    return name


def verified_file(root, name, pin, maximum=32 * MiB):
    path = root / relative(name)
    need(
        path.resolve(strict=True) == path.absolute() and path.is_file(),
        "not a direct file",
    )
    need(path.stat().st_size <= maximum, "file exceeds read bound")
    data = path.read_bytes()
    need(sha(data) == pin, "file identity mismatch")
    return data


def ref(root, link):
    return verified_file(root, link["path"], link["sha256"])


def ledger(data):
    records = []
    for line in data.decode().splitlines():
        digest, name = line.split("  ", 1)
        need(re.fullmatch("[0-9a-f]{64}", digest), "malformed ledger")
        records.append((relative(name.removeprefix("./")), digest))
    return unique(records)


def select_archive(path, pin, select, *, child=None):
    """Hash before parsing. Stream known parent members. Nested tarballs use anonymous RAM."""
    if isinstance(path, Path):
        need(
            path.resolve(strict=True) == path.absolute() and path.is_file(),
            "archive path",
        )
        fp = path.open("rb")
    else:
        fp = path
    entries = {}
    seen = set()
    retained = 0
    with fp:
        fp.seek(0)
        need(hashlib.file_digest(fp, "sha256").hexdigest() == pin, "archive identity")
        fp.seek(0)
        with subprocess.Popen(
            ["/usr/bin/zstd", "-qdc", "-M256M"],
            stdin=fp,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin"},
        ) as proc:
            try:
                with tarfile.open(
                    fileobj=proc.stdout, mode="r|", bufsize=MiB
                ) as archive:
                    for m in archive:
                        if m.isdir() and m.name in (".", "./"):
                            continue
                        name = relative(m.name.removeprefix("./"))
                        need(
                            name not in seen and len(seen) < 150000,
                            "duplicate member or limit",
                        )
                        seen.add(name)
                        if m.isdir():
                            continue
                        need(m.isreg() and not m.issparse(), "nonregular member")
                        if not select(name):
                            continue
                        with archive.extractfile(m) as src:
                            if child and name.endswith(".tar.zst"):
                                need(m.size <= 320 * MiB, "oversize nested capture")
                                with os.fdopen(os.memfd_create("ag04"), "w+b") as ram:
                                    while block := src.read(MiB):
                                        ram.write(block)
                                    need(ram.tell() == m.size, "short child")
                                    entries[name] = child(name, ram)
                            else:
                                retained += m.size
                                need(
                                    m.size <= 32 * MiB and retained <= 128 * MiB,
                                    "capture size",
                                )
                                entries[name] = src.read()
                                need(len(entries[name]) == m.size, "short capture")
                while tail := proc.stdout.read(MiB):
                    need(not any(tail), "unexpected archive tail")
                need(proc.wait(timeout=30) == 0, "zstd error")
            finally:
                if proc.poll() is None:
                    proc.kill()
    return entries


def selected_run(name):
    return (
        name
        in (
            "sources.json",
            "diagnostics.jsonl",
            "state.json",
            "source/api.toml",
            "source/proofs/Lib.antt",
            "generated/app/proofs/Lib.antt",
            "generated/app/specs/Lib.antt",
            "generated/app/src/main.rt",
            "source/specs/Contract.antt",
            "source/specs/Witnesses.antt",
            "source/specs/Models.antt",
        )
        or (name.startswith("source/bodies/") and name.endswith(".rt"))
        or (
            name.startswith(
                (
                    "check/link/dev/0/",
                    "build/link/program/",
                    "build/link/program-graph.",
                    "build/link/engine.error.json",
                )
            )
            and name.endswith(
                (
                    "launch.log",
                    "launch.metrics.json",
                    "launch.command.json",
                    "attempt.json",
                    "program-graph.log",
                    "program-graph.metrics.json",
                    "program-graph.command.json",
                    "engine.error.json",
                )
            )
        )
    )


def under(records, prefix):
    return {k[len(prefix) :]: v for k, v in records.items() if k.startswith(prefix)}


def qualification(inputs, public):
    meta = decode(
        verified_file(public, "qualification-r6b/measurement.json", MEASUREMENT)
    )
    need(str(meta["run"]) == Q and meta["subject"] == SUBJECT, "qualification identity")
    hashes = ledger(
        verified_file(inputs, Q + "/review/checksums.txt", meta["checksumsSha256"])
    )
    outside = f"evidence/cli/private/outside/{PARENT}/"
    t11 = outside + "T11/policy.tar.zst"
    t12 = outside + "T12/workflows.tar.zst"
    root = f"evidence/cli/work/project/out/{PARENT}/"
    contra = "evidence/sensitivity/inventory/contradiction/"

    def slot(path, fd):
        if path == t11:
            return select_archive(
                fd, hashes[path], lambda n: n.startswith("captures/mixed/")
            )

        def frozen(key, ram):
            # Immutable pilot revisions reuse one logical base run in disjoint branches.
            prefix = "final/project/out/"

            def wanted(n):
                return n.startswith(prefix) and selected_run(
                    n[len(prefix) :].split("/", 1)[1]
                )

            return select_archive(ram, pins[key], wanted)

        def wanted(n):
            return (
                n
                in (
                    "parent.json",
                    "cli/captures.jsonl",
                    "pilots/json/final/project/api.toml",
                )
                or n
                in {
                    "frozen/json-" + trial + ".tar.zst"
                    for trial in ("open", "unknown", "timeout")
                }
                or n.startswith(("cli/commands/", "cli/observations/"))
            )

        return select_archive(fd, hashes[path], wanted, child=frozen)

    # The inner ledger is not necessarily before its archive in tar order.
    pins = {
        "frozen/json-open.tar.zst": "1c9d4fcd0f6a9dc595646a9b914188c5945e8be00af19a7628969c3292822255",
        "frozen/json-unknown.tar.zst": "e74f5233cfa608fd62237aeebd8b80014668686549baa29084dbdcb385278842",
        "frozen/json-timeout.tar.zst": "8dc1159eaebe3c13fbb1d4c386ca0e2c5e3dafa3ff350453fab0b2058db1a914",
    }
    wanted = {
        t11,
        t12,
        t12 + ".files.json",
        root + "report.json",
        root + "mutations/M-EXACT/change.diff",
        root + "mutations/M-EXACT/link/program/launch.log",
    }
    wanted.update(
        contra + n
        for n in (
            "input/app/src/main.rt",
            "input/app/specs/Lib.antt",
            "change.diff",
            "link/program/diagnostics.json",
            "link/program/launch.log",
            "result.json",
        )
    )
    selected = select_archive(
        inputs / Q / "original/qualification.tar.zst",
        meta["archiveSha256"],
        wanted.__contains__,
        child=slot,
    )
    need(set(selected) == wanted, "incomplete qualification selection")
    for n, value in selected.items():
        if isinstance(value, bytes):
            need(sha(value) == hashes[n], "qualification member digest")
    members = decode(selected[t12 + ".files.json"])
    for n, v in selected[t12].items():
        need(
            (pins[n] if isinstance(v, dict) else sha(v)) == members[n],
            "T12 member digest",
        )
    return (
        selected[t12],
        under(selected[t11], "captures/mixed/"),
        under(selected, root),
        under(selected, contra),
    )


def mcp_files(inputs, public):
    root = inputs / M / "review"
    hashes = ledger(verified_file(root, "checksums.txt", MCP_LEDGER))
    manifest = ledger(verified_file(public, "mcp-r6/SHA256SUMS", MCP_SUMS))
    prefix = "evidence/mcp/"

    def wanted(n):
        if n.startswith("read/work/project/out/"):
            return selected_run(n.split("/", 5)[5]) or n.endswith("/report.json")
        if n.startswith(("read/", "interrupt/", "deny/")):
            parts = n.split("/")
            if len(parts) == 2:
                return parts[1] in (
                    "operator.json",
                    "plan.json",
                    "prove.json",
                    "report.json",
                    "prove.command.json",
                    "report.command.json",
                ) or (
                    parts[1].startswith(("prove.", "report.", "modern.", "legacy."))
                    and parts[1].endswith((".log", ".metrics.json"))
                )
        return n in manifest or n in {
            k + "/session.json"
            for k in ("interrupt/modern", "deny/modern", "read/modern", "read/legacy")
        }

    data = {
        n[len(prefix) :]: verified_file(root, n, h)
        for n, h in hashes.items()
        if n.startswith(prefix) and wanted(n[len(prefix) :])
    }
    for path, pin in manifest.items():
        if path.endswith(("messages.jsonl", "discovery.json")):
            need(
                data[path] == verified_file(public / "mcp-r6", path, pin),
                "public MCP mismatch",
            )
    return data
