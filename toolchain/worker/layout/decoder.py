"""Private operator adapter for the fixed, disposable workerpipes workload.

The check result remains the worker's own. This observer emits measurements
only. The uninstrumented detail run and independent build are controls.
"""

import os
import re
import time
from pathlib import Path

import hotbridge as h

PLAN = "PROVEN_PRELUDE"
PIN = "PROVEN_PRELUDE_SHA256"
SEQUENCE = ("baseline", "change", "repeat", "broken", "repair")
FIELDS = (
    "retained",
    "charged",
    "open_ns",
    "walk_ns",
    "hands_ns",
    "install_ns",
    "hold_ns",
    "settle_ns",
    "rows_ns",
    "bring_calls",
    "partial_calls",
    "partial_ns",
    "part_calls",
    "part_bytes",
    "part_prepare_ns",
    "part_ns",
    "owned_calls",
    "owned_bytes",
    "owned_prepare_ns",
    "owned_ns",
    "table_ns",
    "links_ns",
    "hit_calls",
    "hit_bytes",
    "hit_ns",
    "refused",
    "over_budget",
    "capture_ns",
)
FIELDS += (
    "dag_count",
    "dag_nodes",
    "dag_charge",
    "dag_refused",
    *(
        f"{which}_{suffix}"
        for which in ("file", "packet")
        for suffix in (
            "groups",
            "nodes",
            "hits",
            "active",
            "ns",
            "limit",
            "built",
            "layout",
            "assigned",
            "placed",
        )
    ),
)
FROZEN = (*FIELDS[:2], "dag_count", "dag_nodes", "dag_charge")


def require(ok, message):
    if not ok:
        raise ValueError(f"SDK packet study: {message}")


def plan(material, role, mode, argv, env, pin):
    image = material["compiler"]
    h._arguments(role, argv)
    require(
        argv[0] == image["path"]
        and not any(
            k.startswith(
                ("PROVEN_HOT", "PROVEN_DECODE", "PROVEN_RAM", "PROVEN_PRELUDE", "PROVEN_LOWER")
            )
            for k in env
        )
        and env.get("PROVEN_DECLS") == "1"
        and role in h.ROLES
        and mode in ("count", "use"),
        "wrong command",
    )
    command = [argv[0], "--proven-session-v1", *argv[1:]]
    context = h._json_pin([pin, role, mode, command, env])
    command_pin = h._sha(b"".join(os.fsencode(word) + b"\0" for word in command))
    lines = [
        f"sdk-layout-v1 {role} {mode} {image['sha256']} {image['identity']} {context} {command_pin}"
    ]
    folder = argument_folder(role, argv)
    spec = material["lower"][role]
    require(folder == spec["root"], "changed controlled root")
    lines.append(f"{folder} {spec['count']} {spec['digest']}")
    for path in h._libraries(role):
        lib = material["libraries"][path]
        lines.append(
            " ".join(
                [
                    path,
                    *[
                        str(lib[k])
                        for k in ("sha256", "identity", "start", "length", "first", "end")
                    ],
                ]
            )
        )
    text = "\n".join(lines)
    require(text.isascii() and len(text) <= 8192, "noncanonical plan")
    return {PLAN: text, PIN: h._sha(text.encode("ascii"))}


def counters(line, fields):
    pieces = line.split()
    require(len(pieces) == len(fields), "counter roster")
    out = {}
    for pair, key in zip(pieces, fields, strict=True):
        prefix = key + "="
        value = pair.removeprefix(prefix)
        require(
            pair.startswith(prefix) and re.fullmatch("0|[1-9][0-9]{0,19}", value), "counter fields"
        )
        require(int(value) < 1 << 64, "counter overflow")
        out[key] = int(value)
    return out


def measurement(raw, pin, role, mode, turn, success, prior):
    lines = [x.decode("ascii") for x in raw.splitlines() if x.startswith(b"sdk-layout-v1 ")]
    require(len(lines) == 2, "missing or duplicate measurement")
    start = f"sdk-layout-v1 start {pin} {role} {turn} {mode} "
    end = f"sdk-layout-v1 end {pin} {role} {turn} accepted={str(success).lower()} "
    require(lines[0].startswith(start) and lines[1].startswith(end), "stale or foreign counters")
    record = counters(lines[0][len(start) :], ("bind_ns",))
    record.update(counters(lines[1][len(end) :], FIELDS))
    retained = tuple(record[k] for k in FROZEN)
    require(
        retained[0] <= 65536
        and retained[1] <= 128 << 20
        and (retained[0] == 0) == (retained[1] == 0),
        "storage bound",
    )
    blocks, nodes, charge = retained[2:]
    require(
        blocks <= 96 << 10
        and blocks <= nodes <= blocks * (1 << 19)
        and 768 * blocks <= charge <= 160 << 20
        and (blocks == 0) == (charge == 0)
        and not record["dag_refused"],
        "invalid or poisoned prefix",
    )
    cold = turn == 1 or mode == "count"
    for which in ("file", "packet"):
        groups, n, hit, active, built = (
            record[which + "_" + k] for k in ("groups", "nodes", "hits", "active", "built")
        )
        require(
            hit <= groups <= n
            and hit <= active <= n
            and (hit > 0) == (active > 0)
            and built <= n
            and (not built or turn == 1 and mode == "use")
            and (not cold or not hit),
            "unexpected prefix reuse",
        )
        layout, assigned, placed = (
            record[which + "_" + k] for k in ("layout", "assigned", "placed")
        )
        require(
            layout <= hit
            and layout <= assigned <= n
            and (not layout) == (not assigned)
            and placed <= min(assigned, active)
            and assigned <= layout * (1 << 19)
            and (not cold or not layout),
            "impossible SDK layout counters",
        )
    for suffix in ("calls", "bytes"):
        require(
            record["hit_" + suffix] <= record["owned_" + suffix] <= record["part_" + suffix],
            "inconsistent calls or bytes",
        )
    require(
        record["hit_ns"] <= record["table_ns"] and (not success or record["refused"] == 0),
        "poisoned seed",
    )
    require(
        record["capture_ns"] <= record["table_ns"]
        and (turn == 1 and mode == "use" or not record["capture_ns"]),
        "unexpected capture",
    )
    if turn == 1 or mode == "count":
        require(not (record["hit_calls"] or record["hit_bytes"] or record["hit_ns"]), "cold hit")
    if not success or mode == "count":
        require(not any(retained), "unexpected retention")
    elif turn > 1:
        require(retained == prior, "mutable parse set")
    return record


ROLE_ROOT = Path("/work/roles")
BIN = "bazel-out/k8-fastbuild/bin/"
CHECKED = BIN + "external/rattle+/bazel/checked_"
CLOSURE = (
    "external/rattle+/",
    "external/rattle++call_table+call_table/",
    BIN + "runtime/",
    BIN + "external/rattle+/",
)
PRODUCTS = {
    "bodies": ("hello.rtb", "hello.rtg"),
    "theorem": ("hello.theorem",),
    "tests": ("hello.tests.theorem",),
    "verdict": ("hello.verdict",),
    "publish": ("hello",),
}


def fixed(rows):
    expected = {}
    require(set(rows) == PRODUCTS.keys(), "missing dispatch row")
    for role, products in PRODUCTS.items():
        row = rows[role]
        outputs = [BIN + "app/" + name for name in products]
        if role in h.ROLES:
            outputs.append(outputs[0] + ".cache")
        require(
            set(row["listedOutputs"]) == set(outputs)
            and len(row["listedOutputs"]) == len(outputs)
            and row["cacheHit"] is False
            and row["exitCode"] == 0
            and not row["status"]
            and row["targetLabel"] == "//app:hello" + (".tests" if role == "tests" else "")
            and row["mnemonic"] == "Rattle" + ("Theorem" if role == "tests" else role.title()),
            "stale producer",
        )
        names = set()
        found = False
        for item in row["inputs"]:
            name = item["path"]
            require(
                isinstance(name, str)
                and name.isascii()
                and len(name) <= 512
                and all(
                    part not in ("", ".", "..") and re.fullmatch(r"[a-zA-Z0-9_+./'-]+", part)
                    for part in name.split("/")
                )
                and item["symlinkTargetPath"] == ""
                and name not in names,
                "aliased dependency",
            )
            names.add(name)
            if name.startswith(("app/", BIN + "app/")):
                continue
            if name == rows["theorem"]["commandArgs"][0]:
                require(role != "publish" and item["isTool"] is True, "misclassified tool")
                found = True
                continue
            digest = item["digest"]
            require(
                name.startswith(CLOSURE)
                and item["isTool"] is False
                and digest["hashFunctionName"] == "SHA-256"
                and re.fullmatch("[0-9a-f]{64}", digest["hash"])
                and re.fullmatch("0|[1-9][0-9]{0,9}", digest["sizeBytes"])
                and int(digest["sizeBytes"]) <= 1 << 31,
                "unrecognized fixed dependency",
            )
            entry = (digest["hash"], int(digest["sizeBytes"]))
            require(expected.setdefault(name, entry) == entry, "inconsistent closure")
        require(found == (role != "publish"), "tool missing")
    require(
        0 < len(expected) <= 15000 and sum(s for _, s in expected.values()) <= 10 << 30,
        "closure bound",
    )
    return expected


def checked_names(root, expected):
    def visit(path):
        require(path.resolve(strict=True) == path and path.is_dir(), "irregular lower root")
        with os.scandir(path) as stack:
            for e in stack:
                if e.is_dir(follow_symlinks=False):
                    yield from visit(path / e.name)
                else:
                    require(e.is_file(follow_symlinks=False), "irregular lower entry")
                    yield str((path / e.name).relative_to(root))

    for which in ("logic", "linux_logic"):
        key = CHECKED + which + "/"
        names = {k for k in expected if k.startswith(key)}
        require(names and names == set(visit(root / (CHECKED + which))), "wrong lower roster")


def argument_folder(role, argv):
    require(role in h.ROLES and argv.count("--checked-logic") == 1, "checked root count")
    path = (
        "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_"
        + ("linux_" if role == "verdict" else "")
        + "logic"
    )
    i = argv.index("--checked-logic")
    require(argv[i + 1 : i + 2] == [path], "checked root name")
    return path


def rows_of(role, row):
    folder = argument_folder(role, row["commandArgs"])
    prefix = folder + "/"
    files = {}
    for entry in row["inputs"]:
        name = entry["path"]
        if not name.startswith(prefix):
            continue
        name = name[len(prefix) :]
        if "/" in name or not name.endswith(".oantt"):
            continue
        digest = entry["digest"]
        require(
            re.fullmatch(r"[a-zA-Z0-9.]{1,154}\.oantt", name)
            and name not in files
            and entry["isTool"] is False
            and entry["symlinkTargetPath"] == ""
            and digest["hashFunctionName"] == "SHA-256"
            and re.fullmatch(r"[a-f0-9]{64}", digest["hash"])
            and re.fullmatch(r"[1-9][0-9]{0,8}", digest["sizeBytes"])
            and int(digest["sizeBytes"]) <= 24 << 20,
            "noncanonical lower dependency",
        )
        files[name] = (digest["hash"], int(digest["sizeBytes"]))
    size = sum(v[1] for v in files.values())
    require(0 < len(files) <= 1800 and size <= 192 << 20, "lower set bound")
    listing = "".join(f"{sha} {n} {name}\n" for name, (sha, n) in sorted(files.items()))
    return folder, files, size, h._sha(listing.encode("ascii"))


def inventory(p, rows, driver, root):
    base = h._inputs(p, rows, driver, root)
    expected = fixed(rows)
    checked_names(root, expected)
    lower = {}
    for role in h.ROLES:
        folder, files, size, digest = rows_of(role, rows[role])
        members = {
            k.removeprefix(folder + "/"): v
            for k, v in expected.items()
            if k.startswith(folder + "/")
            and k.endswith(".oantt")
            and "/" not in k.removeprefix(folder + "/")
        }
        require(files == members, "incomplete role bindings")
        lower[role] = {"root": folder, "count": len(files), "size": size, "digest": digest}
    base["lower"] = lower
    support = {}
    for name, (expected_sha, length) in expected.items():
        path = root / name
        # The Bazel execroot links external sources into the isolated SDK
        # or work tree. Its generated archives must be direct regular files.
        resolved = path.resolve(strict=True)
        require(
            resolved == path
            or (
                name.startswith("external/")
                and (resolved.is_relative_to("/sdk") or resolved.is_relative_to("/work"))
            ),
            "escaped dependency",
        )
        stamp = h._stamp(path.stat())
        if name in base["libraries"]:
            known = base["libraries"][name]
            require(
                (known["sha256"], known["size"], known["identity"])
                == (expected_sha, length, stamp),
                "provider closure",
            )
        else:
            require(
                path.stat().st_size == length
                and p.sha(path) == expected_sha
                and h._stamp(path.stat()) == stamp,
                "changed support",
            )
        support[name] = {"identity": stamp, "sha256": expected_sha, "resolved": str(resolved)}
    base["support"] = support
    base["unitActions"] = {k: h._json_pin(rows[k]) for k in PRODUCTS}
    return base


def seal(p, label, expect):
    # This assertion is local to the private operator. No untrusted symbol,
    # worker option or saved release receipt can grant the next request.
    path = p.RESULT / (label + ".outputs.json")
    source = p.parse(path.read_bytes())
    directory = ROLE_ROOT / label
    require(
        directory.is_dir()
        and directory.resolve(strict=True) == directory
        and source["releaseCredit"] is False
        and source["outcomes"] == expect
        and source["startedNs"] < source["finishedNs"]
        and source["elapsedNs"] == source["finishedNs"] - source["startedNs"],
        "missing closed previous request",
    )
    roster = {n for group in PRODUCTS.values() for n in group} if label != "broken" else set()
    files = source["files"]
    require(
        {k for k in files if "/" not in k} == roster and not list(directory.glob("*.axioms")),
        "unexpected product",
    )
    for name in {n for group in PRODUCTS.values() for n in group}:
        output = directory / name
        require(
            not output.is_symlink()
            and (
                output.is_file() and files[name] == p.sha(output)
                if name in roster
                else not output.exists()
            ),
            "changed product",
        )
    require(not roster or files["hello.verdict"] == files["hello"], "publication drift")
    return p.sha(path)


class Decoder:
    def __init__(self, p, driver, root, rows, *, mode="use"):
        require(mode in ("count", "use"), "unknown mode")
        self.p, self.driver, self.root, self.rows = p, driver, root, rows
        self.mode = mode
        started = time.monotonic_ns()
        self.material = inventory(p, rows, driver, root)
        self.origin = p.RESULT / "decoder.inputs.json"
        p.record(
            self.origin,
            {
                "releaseCredit": False,
                "mode": mode,
                "material": self.material,
                "captureNs": time.monotonic_ns() - started,
            },
        )
        self.pin = p.sha(self.origin)
        self.pending = None
        self.labels = {}
        self.workers = {}
        self.plans = {}
        self.closed = False
        self.outcomes = {}
        self.seals = {}

    def flushed(self):
        for label in self.labels:
            require(
                self.p.sha(self.p.RESULT / (label + ".decoder.json")) == self.labels[label],
                "previous acknowledgment changed",
            )
            saved = self.p.parse((self.p.RESULT / (label + ".decoder.json")).read_bytes())
            require(
                saved["input"] == self.p.sha(self.p.RESULT / (label + ".inputs.json")),
                "prior source changed",
            )
            for role, row in saved["roles"].items():
                directory = self.p.RESULT / (label + "-" + role)
                want = b"" if row["status"] else bytes((0x50, 0x56, 1, row["turn"]))
                require(
                    row["session"] == self.p.sha(directory / "session.json")
                    and row["stderr"] == self.p.sha(directory / "stderr")
                    and (directory / "stdout").read_bytes() == want,
                    "stale worker receipt",
                )
            live = seal(self.p, label, self.outcomes[label])
            require(live == self.seals.setdefault(label, live), "previous request changed")

    def identities(self):
        require(self.p.sha(self.origin) == self.pin, "replaced material")
        fixed_support = self.material["support"]
        checked_names(self.root, fixed_support)
        for name, info in fixed_support.items():
            require(
                h._stamp((self.root / name).stat()) == info["identity"], "changed fixed support"
            )
        image = self.material["compiler"]
        for path, info in [(image["path"], image), *self.material["libraries"].items()]:
            require(
                h._identity(self.root / path) == info["identity"],
                "changed dependency set",
            )

    def arm(self, name, jobs):
        require(
            not self.closed
            and self.pending is None
            and len(self.labels) < len(SEQUENCE)
            and name == SEQUENCE[len(self.labels)],
            "wrong step",
        )
        self.identities()
        self.flushed()
        source = self.p.RESULT / (name + ".inputs.json")
        data = self.p.parse(source.read_bytes())
        require(
            data["releaseCredit"] is False and data["source"] == self.p.files(self.root / "app"),
            "application input",
        )
        for role in h.ROLES:
            args, env = jobs[role]
            extra = plan(self.material, role, self.mode, args, env, self.pin)
            require(self.plans.setdefault(role, extra) == extra, "changed command within lifetime")
            env.update(extra)
        self.pending = (name, self.p.sha(source), h._json_pin(jobs))

    def observe(self, name, jobs, codes):
        p = self.p
        self.identities()
        source = p.RESULT / (name + ".inputs.json")
        key = (name, p.sha(source), h._json_pin(jobs))
        require(self.pending == key and not self.closed, "unarmed outputs")
        require(
            p.parse(source.read_bytes())["source"] == p.files(self.root / "app"), "changed inputs"
        )
        active = ("theorem",) if name == "broken" else h.ROLES
        require(
            codes == ({"theorem": 1} if name == "broken" else dict.fromkeys(PRODUCTS, 0)),
            "unexpected activity or failure",
        )
        self.outcomes[name] = dict(codes)
        roles = {}
        for role in active:
            folder = p.RESULT / (name + "-" + role)
            snapshot = p.parse((folder / "session.json").read_bytes())
            worker = snapshot["job"]
            require(re.fullmatch(r"[1-9][0-9]*-" + role, worker), "wrong job")
            unit = p.RESULT / "sessions" / worker
            command = p.parse((unit / "inputs.json").read_bytes())
            args, env = jobs[role]
            require(
                command["kind"] == role
                and command["environment"] == env
                and command["argv"] == [args[0], "--proven-session-v1", *args[1:]]
                and command["sha256"] == self.material["compiler"]["sha256"]
                and command["cwd"] == str(self.root),
                "mixed worker",
            )
            turn = {"baseline": 1, "change": 2, "repeat": 3, "broken": 4, "repair": 1}[name]
            serial = (snapshot["before"]["pid"], snapshot["before"]["start"])
            success = name != "broken"
            expected = bytes([0x50, 0x56, 1, turn]) if success else b""
            require(
                snapshot["request"] == bytes([turn]).hex()
                and snapshot["answer"] == expected.hex()
                and (folder / "stdout").read_bytes() == expected
                and snapshot["exit"] == (None if success else 1)
                and codes[role] == int(not success)
                and p.sha(folder / "stderr") == snapshot["stderrSha256"],
                "unexpected native outcome",
            )
            state = self.workers.get(worker)
            if turn == 1:
                require(
                    state is None and all(x["serial"] != serial for x in self.workers.values()),
                    "reused process",
                )
                state = {"serial": serial, "taken": 0, "retained": None, "bytes": 0}
                self.workers[worker] = state
            require(
                state
                and state["serial"] == serial
                and state["taken"] == turn - 1
                and state["bytes"] == snapshot["stderrOffset"],
                "event chain",
            )
            raw = (folder / "stderr").read_bytes()
            require(len(raw) == snapshot["stderrBytes"], "truncated stream")
            event = measurement(raw, env[PIN], role, self.mode, turn, success, state["retained"])
            state.update(
                taken=turn,
                retained=tuple(event[k] for k in FROZEN),
                bytes=state["bytes"] + len(raw),
            )
            roles[role] = {
                "worker": worker,
                "turn": turn,
                "plan": env[PIN],
                "event": event,
                "status": codes[role],
                "session": p.sha(folder / "session.json"),
                "stderr": p.sha(folder / "stderr"),
            }
        destination = p.RESULT / (name + ".decoder.json")
        p.record(
            destination,
            {"releaseCredit": False, "input": key[1], "bindings": self.pin, "roles": roles},
        )
        self.labels[name] = p.sha(destination)
        self.pending = None

    def close(self):
        p = self.p
        require(
            not self.closed
            and self.pending is None
            and tuple(self.labels) == SEQUENCE
            and len(self.workers) == 6,
            "incomplete run",
        )
        require(
            all(
                p.sha(p.RESULT / (name + ".decoder.json")) == stamp
                for name, stamp in self.labels.items()
            ),
            "replaced counters",
        )
        self.identities()
        self.flushed()
        require(
            self.material == inventory(p, self.rows, self.driver, self.root),
            "changed dependency bytes",
        )
        endings = {}
        for worker, state in self.workers.items():
            src = p.RESULT / "sessions" / worker
            end = p.parse((src / "end.json").read_bytes())
            require(
                end["requests"] == state["taken"]
                and end["pid"] == state["serial"][0]
                and not end["aborted"]
                and not end["unexpected"]
                and end["exit"] == int(state["taken"] == 4)
                and end["stderr"] == p.sha(src / "stderr")
                and (src / "stderr").stat().st_size == state["bytes"],
                "termination",
            )
            endings[worker] = p.sha(src / "end.json")
        p.record(
            p.RESULT / "decoder.json",
            {
                "releaseCredit": False,
                "mode": self.mode,
                "input": self.pin,
                "steps": self.labels,
                "outputs": self.seals,
                "ended": endings,
            },
        )
        self.closed = True
