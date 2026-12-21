"""Private operator adapter for the fixed, disposable workerpipes workload.

The check result remains the worker's own. This observer emits measurements
only. The uninstrumented detail run and independent build are controls.
"""

import os
import re
import time

import hotbridge as h

PLAN = "PROVEN_RAM"
PIN = "PROVEN_RAM_SHA256"
SEQUENCE = ("baseline", "change", "repeat", "broken", "repair")
FIELDS = ("retained_heads", "retained_fulls", "retained_bodies", "raw_files", "raw_bytes") + tuple(
    f"{kind}_{metric}"
    for kind in ("head", "full", "apart")
    for metric in ("calls", "bytes", "hits", "parse_ns", "copy_ns", "total_ns")
)


def require(ok, message):
    if not ok:
        raise ValueError(f"lower RAM study: {message}")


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


def stamps(root):
    require(root.resolve(strict=True) == root and root.is_dir(), "indirect lower directory")
    entries = {}
    with os.scandir(root) as items:
        for entry in items:
            if entry.name.endswith(".oantt"):
                require(
                    len(entries) < 1800 and entry.name not in entries, "unexpected lower directory"
                )
                entries[entry.name] = h._stamp(entry.stat(follow_symlinks=False))
    return entries


def materials(p, rows, driver, root):
    result = h._inputs(p, rows, driver, root)
    lower = {}
    seen = {}
    for role in h.ROLES:
        folder, files, size, manifest = rows_of(role, rows[role])
        if folder in lower:
            require(seen[folder] == files, "different shared roots")
            continue
        tree = root / folder
        identities = stamps(tree)
        require(files.keys() == identities.keys(), "unlisted or missing lower file")
        for name, (sha, n) in files.items():
            src = tree / name
            require(src.stat().st_size == n and p.sha(src) == sha, "lower digest")
        require(identities == stamps(tree), "lower changed")
        lower[folder] = {"bytes": size, "sha256": manifest, "identities": identities}
        seen[folder] = files
    result["lower"] = lower
    return result


def plan(material, role, mode, argv, env, pin):
    image = material["compiler"]
    h._arguments(role, argv)
    require(
        argv[0] == image["path"]
        and not any(
            k.startswith(("PROVEN_HOT", "PROVEN_DECODE", "PROVEN_RAM", "PROVEN_LOWER")) for k in env
        )
        and env.get("PROVEN_DECLS") == "1"
        and role in h.ROLES
        and mode in ("count", "use"),
        "wrong command",
    )
    command = [argv[0], "--proven-session-v1", *argv[1:]]
    context = h._json_pin([pin, role, mode, command, env])
    folder = argument_folder(role, argv)
    source = material["lower"][folder]
    require(all(x.isascii() and "\0" not in x for x in command), "noncanonical argv")
    cmdsha = h._sha(("\0".join(command) + "\0").encode("ascii"))
    text = " ".join(
        (
            "ram-v1",
            role,
            mode,
            image["sha256"],
            image["identity"],
            context,
            cmdsha,
            folder,
            str(len(source["identities"])),
            source["sha256"],
        )
    )
    require(text.isascii() and len(text) <= 1024, "noncanonical plan")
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
        out[key] = int(value)
    return out


def measurement(raw, pin, role, mode, turn, success, prior):
    lines = [x.decode("ascii") for x in raw.splitlines() if x.startswith(b"ram-v1 ")]
    require(len(lines) == 2, "missing or duplicate measurement")
    start = f"ram-v1 start {pin} {role} {turn} {mode} "
    end = f"ram-v1 end {pin} {role} {turn} accepted={str(success).lower()} "
    require(lines[0].startswith(start) and lines[1].startswith(end), "stale or foreign counters")
    record = counters(lines[0][len(start) :], ("bind_ns",))
    record.update(counters(lines[1][len(end) :], FIELDS))
    retained = tuple(record[k] for k in FIELDS[:3])
    require(
        0 < record["raw_files"] <= 1800
        and 0 < record["raw_bytes"] <= 192 << 20
        and max(retained) <= record["raw_files"],
        "storage bound",
    )
    for prefix in ("head", "full", "apart"):
        require(record[prefix + "_hits"] <= record[prefix + "_calls"], "impossible hit count")
        if turn == 1 or mode == "count":
            require(record[prefix + "_hits"] == 0, "cold hit")
    if not success or mode == "count" or turn == 8:
        require(not any(retained), "unexpected retention")
    elif turn > 1:
        require(retained == prior, "mutable parse set")
    return record


class Decoder:
    def __init__(self, p, driver, root, rows, *, mode="use"):
        require(mode in ("count", "use"), "unknown mode")
        self.p, self.driver, self.root, self.rows = p, driver, root, rows
        self.mode = mode
        started = time.monotonic_ns()
        self.material = materials(p, rows, driver, root)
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

    def identities(self):
        require(self.p.sha(self.origin) == self.pin, "replaced material")
        image = self.material["compiler"]
        for path, info in [(image["path"], image), *self.material["libraries"].items()]:
            require(
                h._identity(self.root / path) == info["identity"],
                "changed dependency set",
            )

        for path, group in self.material["lower"].items():
            require(stamps(self.root / path) == group["identities"], "lower directory changed")

    def arm(self, name, jobs):
        require(
            not self.closed
            and self.pending is None
            and len(self.labels) < len(SEQUENCE)
            and name == SEQUENCE[len(self.labels)],
            "wrong step",
        )
        self.identities()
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
        require(set(active) == (set(codes) & set(h.ROLES)), "unexpected roles")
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
                retained=tuple(event[k] for k in FIELDS[:3]),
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
        require(
            self.material == materials(p, self.rows, self.driver, self.root),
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
                "ended": endings,
            },
        )
        self.closed = True
