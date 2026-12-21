"""Issuer and independent measurement checks for the disposable hot reader.

Only for the private single-writer worker study. The input authority here is
the fresh Bazel production build under the authenticated experimental compiler.
No generated application artifacts, cache decisions or proof records are shared.
"""

import hashlib
import json
import os
import re
import stat
import time
from collections import Counter
from pathlib import Path

ROOT = "bazel-out/k8-fastbuild/bin/external/rattle+/library/"
CRATES = ("core", "os", "access", "global", "alloc", "heap", "std")
ROLES = ("theorem", "tests", "verdict")
BLOCK = 4096
SHARE = 1 << 20
CAP = 32768


def _check(ok, what):
    if not ok:
        raise ValueError(f"reader study: {what}")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _json_pin(value):
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _stamp(info):
    _check(stat.S_ISREG(info.st_mode), "non-file")
    return ":".join(
        str(x)
        for x in (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mode,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
    )


def _identity(path):
    _check(path.resolve(strict=True) == path, "indirect path")
    return _stamp(path.lstat())


def _libraries(role):
    suffix = "theorem" if role == "verdict" else "contracts"
    return [f"{ROOT}{crate}/{crate}.{suffix}" for crate in CRATES]


def _consume(path, sha, size):
    identity = _identity(path)
    _check(72 <= size <= 1 << 31 and path.stat().st_size == size, "dependency size")
    # Hash the complete regular file. Derive the exact abscissae independently
    # from disk.rt's tail and interface.rs's two hexadecimal number fields.
    with path.open("rb") as stream:
        fd = stream.fileno()
        _check(identity == _stamp(os.fstat(fd)), "descriptor changed")
        _check(
            hashlib.file_digest(stream, "sha256").hexdigest() == sha,
            "dependency SHA-256",
        )
        length = int.from_bytes(os.pread(fd, 8, size - 8), "little")
        start = size - 8 - length
        _check(start >= 0 and length >= 64, "tail interval")
        header = os.pread(fd, 32, start)
        _check(re.fullmatch(rb"[0-9a-f]{32}", header), "interface header")
        first, end = 32 + int(header[16:], 16), length - 32
        _check(first <= end, "body interval")
        _check(
            identity == _stamp(os.fstat(fd)) == _identity(path), "dependency changed"
        )
    return {
        "sha256": sha,
        "size": size,
        "identity": identity,
        "start": start,
        "length": length,
        "first": first,
        "end": end,
    }


def _arguments(role, argv):
    _check(
        argv[1] == ("verdict" if role == "verdict" else "theorem")
        and argv.count("--tests") == int(role == "tests")
        and [
            a
            for a in argv
            if a.startswith(ROOT) and a.endswith((".theorem", ".contracts"))
        ]
        == _libraries(role),
        "wrong command, role or library order",
    )


def _inputs(p, rows, driver, root):
    libraries, image = {}, None
    driver_pin = p.sha(driver)
    _check(
        driver_pin != p.COMPILER and root.resolve(strict=True) == root,
        "unprojected image or alias",
    )
    for role in ROLES:
        row = rows[role]
        _check(
            row["targetLabel"] == p.TARGET + (".tests" if role == "tests" else "")
            and row["mnemonic"]
            == ("RattleVerdict" if role == "verdict" else "RattleTheorem")
            and row["cacheHit"] is False
            and row["exitCode"] == 0
            and not row["status"],
            "unverified producer action",
        )
        argv = row["commandArgs"]
        _arguments(role, argv)
        inputs = {entry["path"]: entry for entry in row["inputs"]}
        _check(len(inputs) == len(row["inputs"]), "duplicate action inputs")
        for name in [argv[0], *_libraries(role)]:
            entry = inputs[name]
            path = root / name
            _check(
                path.is_relative_to(root)
                and ".." not in path.parts
                and not Path(name).is_absolute()
                and entry["isTool"] == (name == argv[0])
                and not entry["symlinkTargetPath"]
                and entry["digest"]["hashFunctionName"] == "SHA-256",
                "indirect or misclassified input",
            )
            sha, size = entry["digest"]["hash"], int(entry["digest"]["sizeBytes"])
            if name == argv[0]:
                current = {
                    "path": name,
                    "sha256": sha,
                    "size": size,
                    "identity": _identity(path),
                }
                if image is None:
                    _check(
                        p.sha(path) == driver_pin == sha
                        and path.stat().st_size == size,
                        "driver",
                    )
                    image = current
                _check(current == image, "mixed compilers")
            elif name not in libraries:
                libraries[name] = _consume(path, sha, size)
            else:
                other = libraries[name]
                _check(
                    other["sha256"] == sha and other["size"] == size,
                    "mixed action support",
                )
    _check(
        len({x["identity"] for x in libraries.values()}) == len(libraries),
        "aliased supports",
    )
    return {
        "compiler": image,
        "libraries": libraries,
        "actions": {k: _json_pin(rows[k]) for k in ROLES},
        "spawns": p.sha(p.RESULT / "production/spawns.json"),
        "root": str(root),
    }


def _plan(name, role, mode, material, argv, env, inputs_pin):
    image = material["compiler"]
    _arguments(role, argv)
    _check(
        argv[0] == image["path"] and not any(k.startswith("PROVEN_HOT") for k in env),
        "activation",
    )
    command = _sha(b"".join(os.fsencode(a) + b"\0" for a in argv))
    context = _json_pin(
        [_json_pin(material), name, role, mode, command, env, inputs_pin]
    )
    lines = [
        f"hot-v1 {name} {role} {mode} {command} {image['sha256']} {image['identity']} {context}"
    ]
    for path in _libraries(role):
        lib = material["libraries"][path]
        lines.append(
            " ".join(
                [
                    path,
                    *(
                        str(lib[k])
                        for k in (
                            "sha256",
                            "identity",
                            "start",
                            "length",
                            "first",
                            "end",
                        )
                    ),
                ]
            )
        )
    text = "\n".join(lines)
    _check(len(text) <= 8192, "oversized plan")
    return {"PROVEN_HOT": text, "PROVEN_HOT_SHA256": _sha(text.encode("ascii"))}


def _numbers(line, n):
    tokens = line.split(" ")
    _check(
        len(tokens) == n
        and all(re.fullmatch(r"0|[1-9][0-9]{0,19}", s) for s in tokens),
        "invalid counters",
    )
    return tuple(map(int, tokens))


def _width(first, end, size):
    return min(end * BLOCK, size) - first * BLOCK


def _packet(path, pin, mode, libs):
    _identity(path)
    _check(0 < path.stat().st_size <= 64 << 20, "observation size")
    header, *lines = path.read_bytes().decode("ascii").split("\n")
    _check(lines and lines.pop() == "", "truncated read census")
    version, bound, sha, numbers = header.split(" ", 3)
    idx, serial, visit, scans, scanned, calls, size, hits, reused, pages = _numbers(
        numbers, 10
    )
    _check(
        version == "hot-v1"
        and pin == bound
        and idx < len(libs)
        and path.name == f"hot-{serial}-{visit}.txt"
        and libs[idx]["sha256"] == sha,
        "observation binding",
    )
    body = libs[idx]["end"] - libs[idx]["first"]
    _check(
        scanned == body
        and scans == (body + SHARE - 1) // SHARE
        and hits <= calls
        and hits <= reused <= hits * 8 * BLOCK
        and reused <= size <= calls * SHARE
        and calls - hits <= size - reused
        and pages <= CAP
        and (mode == "cache" or not (pages or hits or reused)),
        "reader or damage-scan volume",
    )
    ranges = []
    end = requested = served = total = hot = 0
    for line in lines:
        first, count, reads, saved = _numbers(line, 4)
        _check(
            first >= end
            and count
            and first + count <= (body + BLOCK - 1) // BLOCK
            and 0 <= saved < reads <= calls
            and saved <= hits,
            "overlap, bad page or hit count",
        )
        end = first + count
        weight = _width(first, end, body)
        requested += reads * weight
        served += saved * weight
        total += count
        hot += count if saved else 0
        ranges.append((first, end, reads, saved))
    _check(
        (requested, served) == (size, reused) and hot <= pages <= total,
        "page totals",
    )
    counters = {
        "scanReads": scans,
        "scanBytes": scanned,
        "demandReads": calls,
        "demandBytes": size,
        "hitReads": hits,
        "hitBytes": reused,
        "storedBlocks": pages,
        "fileReads": scans + calls - hits,
        "fileBytes": scanned + size - reused,
    }
    return serial, visit, idx, counters, ranges


def _merge(*series):
    """Sweep block runs together without expanding one entry per page."""
    delta = {}
    for i, ranges in enumerate(series):
        for first, end, reads, saved in ranges:
            for at, sign in ((first, 1), (end, -1)):
                row = delta.setdefault(at, [0] * (len(series) * 2))
                row[2 * i] += reads * sign
                row[2 * i + 1] += saved * sign
    latest, counts = 0, [0] * (len(series) * 2)
    for at in sorted(delta):
        if any(counts):
            yield latest, at, *counts
        counts = [a + b for a, b in zip(counts, delta[at], strict=True)]
        latest = at


def _ranges(runs, lib):
    """Busiest exact body intervals by accesses to each physical block."""
    size = lib["end"] - lib["first"]
    start = lib["start"] + lib["first"]
    return {
        "coveredBytes": sum(_width(a, b, size) for a, b, *_ in runs),
        "top": [
            {
                "offset": start + a * BLOCK,
                "length": _width(a, b, size),
                "readsEach": n,
                "hitsEach": h,
            }
            for a, b, n, h in sorted(runs, key=lambda x: (-x[2], x[0]))[:8]
        ],
    }


def _role(folder, pin, mode, libs, success):
    latest, packets = {}, {}
    samples = [_packet(path, pin, mode, libs) for path in folder.glob("hot-*")]
    for serial, visit, idx, counts, ranges in sorted(samples):
        if serial in latest:
            prev, old, prior, earlier = latest[serial]
            _check(visit == prev + 1 and idx == old, "mixed file or missing checkpoint")
            _check(
                all(counts[k] >= v for k, v in prior.items()), "decreased read volume"
            )
            _check(
                all(r >= a and h >= b for _, _, a, b, r, h in _merge(earlier, ranges)),
                "lost page counts",
            )
        else:
            _check(serial == len(latest) and visit == 0, "missing first checkpoint")
        latest[serial] = (visit, idx, counts, ranges)
        packets[f"hot-{serial}-{visit}.txt"] = counts
    _check({x[1] for x in latest.values()} == set(range(len(libs))), "missing library")
    _check(
        not success or all(x[0] for x in latest.values()),
        "missing final integrity check",
    )
    totals, page_sets = Counter(), []
    for _, _, counts, _ in latest.values():
        totals.update(counts)
    # A fresh Stored may open the same provider more than once. Sum only
    # final counters of independent opens, never cumulative checkpoints.
    for index in range(len(libs)):
        parts = [x[3] for x in latest.values() if x[1] == index]
        page_sets.append(
            [
                (a, b, sum(counts[::2]), sum(counts[1::2]))
                for a, b, *counts in _merge(*parts)
            ]
        )
    return {
        "totals": dict(totals),
        "checkpoints": packets,
        "demand": {
            crate: _ranges(page_sets[i], libs[i]) for i, crate in enumerate(CRATES)
        },
    }, page_sets


def _shared(prod, tests, libs):
    # Same complete file digest, same absolute body offset, same input role.
    # No claim of byte equivalence between .contracts and .theorem.
    common = {}
    for i, crate in enumerate(CRATES):
        ranges = [
            (a, b, x, y) for a, b, x, _, y, _ in _merge(prod[i], tests[i]) if x and y
        ]
        lib = libs[i]
        base, length = lib["start"] + lib["first"], lib["end"] - lib["first"]
        common[crate] = {
            "sha256": lib["sha256"],
            "coveredBytes": sum(_width(a, b, length) for a, b, _, _ in ranges),
            "top": [
                {
                    "offset": base + a * BLOCK,
                    "length": _width(a, b, length),
                    "theoremReadsEach": x,
                    "testsReadsEach": y,
                }
                for a, b, x, y in sorted(
                    ranges, key=lambda r: (-min(r[2:]), -sum(r[2:]), r[0])
                )[:8]
            ],
        }
    return common


def capture(p, driver, root, rows):
    """Call after fresh production. Recheck with close() before the next build."""
    return _Session(p, driver, root, rows)


class _Session:
    def __init__(self, p, driver, root, rows):
        start = time.monotonic_ns()
        self.p, self.driver, self.root, self.rows = p, driver, root, rows
        self.labels, self.pending, self.closed = {}, None, False
        self.material = _inputs(p, rows, driver, root)
        self.origin = p.RESULT / "reader-inputs.json"
        p.record(
            self.origin,
            {
                "releaseCredit": False,
                "captureNs": time.monotonic_ns() - start,
                "inputs": self.material,
                "block": BLOCK,
                "window": 8,
                "limit": CAP,
            },
        )
        self.pin = p.sha(self.origin)

    def _check_files(self, name):
        p = self.p
        _check(p.sha(self.origin) == self.pin, "changed study inputs")
        image = self.material["compiler"]
        _check(
            _identity(self.root / image["path"]) == image["identity"], "changed driver"
        )
        for path, spec in self.material["libraries"].items():
            _check(_identity(self.root / path) == spec["identity"], "changed library")
        path = p.RESULT / f"{name}.inputs.json"
        data = p.parse(path.read_bytes())
        _check(
            data["releaseCredit"] is False
            and data["source"] == p.files(self.root / "app"),
            "wrong generation",
        )
        return p.sha(path)

    def arm(self, name, jobs, *, enable=True):
        """Arm only exact proof roles after all other environment and argv changes."""
        start = time.monotonic_ns()
        _check(
            not self.closed
            and self.pending is None
            and name not in self.labels
            and re.fullmatch("[a-z][a-z0-9-]{0,47}", name),
            "bad study transition",
        )
        inputs_pin = self._check_files(name)
        mode = "cache" if enable else "count"
        expected = {}
        for role in ROLES:
            argv, env = jobs[role]
            plan = _plan(name, role, mode, self.material, argv, env, inputs_pin)
            env.update(plan)
            expected[role] = (list(argv), dict(env))
        self.pending = name, inputs_pin, mode, expected, time.monotonic_ns() - start

    def observe(self, name, jobs, codes):
        """Join command and reader records after timing, including a rejected proof."""
        start = time.monotonic_ns()
        _check(self.pending is not None, "unarmed study")
        wanted, inputs_pin, mode, expected, arm_ns = self.pending
        _check(
            name == wanted and inputs_pin == self._check_files(name), "changed context"
        )
        _check(
            (set(codes) == {"theorem"} and codes["theorem"])
            or (
                set(codes) == {*ROLES, "bodies", "publish"} and not any(codes.values())
            ),
            "wrong action set",
        )
        p = self.p
        observations, pages = {}, {}
        for role in ROLES:
            folder = p.RESULT / f"{name}-{role}"
            if role not in codes:
                _check(not folder.exists(), "unexpected action")
                continue
            command = p.parse((folder / "command.json").read_bytes())
            argv, env = expected[role]
            _check(
                (command["argv"], command["environment"]) == jobs[role] == (argv, env)
                and command["cwd"] == str(self.root)
                and command["exit"] == codes[role],
                "command mismatch",
            )
            pins = [self.material["libraries"][path] for path in _libraries(role)]
            rec, pages[role] = _role(
                folder, env["PROVEN_HOT_SHA256"], mode, pins, not codes[role]
            )
            rec["command"] = p.sha(folder / "command.json")
            rec["claims"] = env["PROVEN_HOT_SHA256"]
            rec["exit"] = codes[role]
            observations[role] = rec
        common = None
        if "tests" in pages:
            supports = [
                self.material["libraries"][path] for path in _libraries("theorem")
            ]
            common = _shared(pages["theorem"], pages["tests"], supports)
        record = p.RESULT / f"{name}.reader.json"
        p.record(
            record,
            {
                "releaseCredit": False,
                "support": self.pin,
                "inputs": inputs_pin,
                "mode": mode,
                "roles": observations,
                "sharedContracts": common,
                "armNs": arm_ns,
                "observerNs": time.monotonic_ns() - start,
            },
        )
        self.labels[record.name] = p.sha(record)
        self.pending = None

    def close(self):
        start = time.monotonic_ns()
        p = self.p
        _check(
            not self.closed and self.pending is None and self.labels, "incomplete study"
        )
        _check(
            _inputs(p, self.rows, self.driver, self.root) == self.material
            and self.pin == p.sha(self.origin)
            and all(p.sha(p.RESULT / path) == pin for path, pin in self.labels.items()),
            "support or trace drift",
        )
        p.record(
            p.RESULT / "reader-closed.json",
            {
                "releaseCredit": False,
                "support": self.pin,
                "reports": self.labels,
                "recheckNs": time.monotonic_ns() - start,
            },
        )
        self.closed = True
