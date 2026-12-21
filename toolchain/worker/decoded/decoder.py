"""Private operator adapter for the fixed, disposable workerpipes workload.

The check result remains the worker's own. This observer emits measurements
only. The uninstrumented detail run and independent build are controls.
"""

import re
import time

import hotbridge as h

PLAN = "PROVEN_DECODE"
PIN = "PROVEN_DECODE_SHA256"
SEQUENCE = ("baseline", "change", "repeat", "broken", "repair")
FIELDS = ("retained", "retained_bytes", "retained_lines") + tuple(
    f"{kind}_{metric}"
    for kind in ("head", "json")
    for metric in ("calls", "bytes", "hits", "parse_ns", "copy_ns", "total_ns")
)


def require(ok, message):
    if not ok:
        raise ValueError(f"decode study: {message}")


def plan(material, role, mode, argv, env, pin):
    image = material["compiler"]
    h._arguments(role, argv)
    require(
        argv[0] == image["path"]
        and not any(k.startswith(("PROVEN_HOT", "PROVEN_DECODE", "PROVEN_LOWER")) for k in env)
        and env.get("PROVEN_DECLS") == "1"
        and role in h.ROLES
        and mode in ("count", "use"),
        "wrong command",
    )
    command = [argv[0], "--proven-session-v1", *argv[1:]]
    context = h._json_pin([pin, role, mode, command, env])
    lines = [f"decoded-v1 {role} {mode} {image['sha256']} {image['identity']} {context}"]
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
        out[key] = int(value)
    return out


def measurement(raw, pin, role, mode, turn, success, prior):
    lines = [x.decode("ascii") for x in raw.splitlines() if x.startswith(b"decode-v1 ")]
    require(len(lines) == 2, "missing or duplicate measurement")
    start = f"decode-v1 start {pin} {role} {turn} {mode} "
    end = f"decode-v1 end {pin} {role} {turn} accepted={str(success).lower()} "
    require(lines[0].startswith(start) and lines[1].startswith(end), "stale or foreign counters")
    record = counters(lines[0][len(start) :], ("bind_ns",))
    record.update(counters(lines[1][len(end) :], FIELDS))
    retained = tuple(record[k] for k in FIELDS[:3])
    require(
        retained[0] <= 3072 and retained[1] <= 32 << 20 and retained[2] <= 4 << 20, "storage bound"
    )
    for prefix in ("head", "json"):
        require(record[prefix + "_hits"] <= record[prefix + "_calls"], "impossible hit count")
        if turn == 1 or mode == "count":
            require(record[prefix + "_hits"] == 0, "cold hit")
    if not success or mode == "count":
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
        self.material = h._inputs(p, rows, driver, root)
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
            self.material == h._inputs(p, self.rows, self.driver, self.root),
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
