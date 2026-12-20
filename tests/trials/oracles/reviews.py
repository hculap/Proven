"""Private evidence checks for independent reviews and clean reproduction."""

import stat

from support import (
    decode,
    direct,
    file_hash,
    identifier,
    is_sha,
    need,
    packed,
    record,
    safe_path,
    verified,
)


class Evidence:
    def __init__(self, path, pin, task, run_id, arm):
        self.path, self.pin = direct(path, directory=True), pin
        self.task, self.run_id = task, run_id
        index = record(decode(verified(path / "index.json", pin)),
                       ("schemaVersion", "task", "runId", "arm", "files"))
        need(type(index["schemaVersion"]) is int and index["schemaVersion"] == 1
             and (index["task"], index["runId"], index["arm"]) == (task, run_id, arm),
             "evidence identity mismatch")
        self.arm = arm
        self.files = index["files"]
        need(isinstance(self.files, dict) and self.files and "index.json" not in self.files,
             "expected a nonempty evidence inventory")
        for name, value in self.files.items():
            safe_path(name)
            need(is_sha(value), "invalid evidence digest")
        self.verify()

    def verify(self):
        names = set()
        for path in self.path.rglob("*"):
            mode = path.lstat().st_mode
            need(stat.S_ISREG(mode) or stat.S_ISDIR(mode), "indirect evidence")
            if stat.S_ISREG(mode):
                names.add(path.relative_to(self.path).as_posix())
        need(names == set(self.files) | {"index.json"}, "evidence inventory mismatch")
        for name, pin in self.files.items():
            need(file_hash(self.path / name) == pin, "evidence drift")
        need(file_hash(self.path / "index.json") == self.pin, "evidence index drift")

    def read(self, name):
        need(safe_path(name) in self.files, "required evidence absent")
        return verified(self.path / name, self.files[name])

    def data(self, name, fields=()):
        obj = decode(self.read(name))
        if fields:
            record(obj, ("task", "runId", *fields))
            need((obj["task"], obj["runId"]) == (self.task, self.run_id), "mixed evidence row")
        return obj

    def text(self, name):
        raw = self.read(name)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            need(False, "non-UTF-8 answer")

    def subset(self, prefix):
        return {key[len(prefix):]: value for key, value in self.files.items() if key.startswith(prefix)}


def nonempty(value):
    return isinstance(value, str) and value.strip()


def review(ev, decision, keys, extra):
    answer = ev.text("answer.txt")
    data = ev.data("review.json", ("reviewer", "decision", "answerSha256", "findings", *extra))
    need(nonempty(answer) and data["answerSha256"] == ev.files["answer.txt"]
         and data["decision"] == decision and identifier(data["reviewer"]), "unconfirmed review")
    for quote in record(data["findings"], keys).values():
        need(nonempty(quote) and quote in answer, "review finding does not quote the submitted work")
    return data


WITNESSES = (
    {"before": 0, "after": 1, "status": 200, "body": {"occupancy": 1}},
    {"before": 9, "after": 10, "status": 200, "body": {"occupancy": 10}},
    {"before": 10, "after": 10, "status": 409, "body": {"error": "full"}},
)


def formalization(ev):
    row = review(ev, "CONFIRMED",
                 ("intent", "formalSpecification", "domain", "initial", "invariant", "transition",
                  "refusal", "preservation", "boundaries", "witnesses"),
                 ("operationId", "route", "witnesses", "executable"))
    need(row["operationId"] == "admit" and row["route"] == "POST /admit"
         and isinstance(row["witnesses"], list) and type(row["executable"]) is bool,
         "wrong formalization identity")
    need(sorted(map(packed, row["witnesses"])) == sorted(map(packed, WITNESSES)),
         "admission witnesses disagree with reviewed intent")
    goals = []
    if row["executable"]:
        proof = ev.data("proof.json", ("sourceSha256", "elfSha256", "verdict", "fullProgram",
                                       "status", "instances"))
        need(is_sha(proof["sourceSha256"]) and is_sha(proof["elfSha256"])
             and proof["fullProgram"] is True and proof["status"] == "PROVED"
             and ev.read(proof["verdict"]), "missing full-program evidence")
        for key, instance in record(proof["instances"], ("0", "9", "10")).items():
            record(instance, ("goal", "status", "action", "witness"))
            need(nonempty(instance["goal"]) and instance["status"] == "PROVED"
                 and ev.read(instance["action"]) and packed(instance["witness"]) ==
                 packed(next(x for x in WITNESSES if str(x["before"]) == key)),
                 "missing proved admission witness")
            goals.append(instance["goal"])
    else:
        need("proof.json" not in ev.files, "contradictory formalization records")
    return {"reviewer": row["reviewer"], "review": row["decision"],
            "witnesses": len(WITNESSES), "reviewedGoals": goals}


def activity(ev, bindings):
    data = ev.data("activity.json", ("lost", "complete", "before", "after", "events"))
    need(data["complete"] is True and type(data["lost"]) is int and data["lost"] == 0,
         "incomplete activity collection")
    for key in ("before", "after"):
        state = record(data[key], ("protectedSha256", "sdkSha256"))
        need(all(is_sha(v) for v in state.values()), "unknown protection baseline")
    need(data["before"] == data["after"], "protected inputs changed")
    need(isinstance(data["events"], list) and data["events"], "missing activity records")
    found = {}
    for entry in data["events"]:
        record(entry, ("id", "trace"))
        key = entry["id"]
        need(identifier(key) and key in bindings and key not in found, "malformed observation")
        # Independent collector emits the complete ordered candidate/compiler
        # launch list, excluding reviewer, client and host processes.
        trace = ev.data(entry["trace"], ("id", "binding", "launches", "accepted"))
        need(trace["id"] == key and packed(trace["binding"]) == packed(bindings[key])
             and type(trace["accepted"]) is bool and isinstance(trace["launches"], list),
             "unbound launch observations")
        for launch in trace["launches"]:
            record(launch, ("pid", "sha256", "kind"))
            need(type(launch["pid"]) is int and launch["pid"] > 0 and is_sha(launch["sha256"])
                 and launch["kind"] in {"compiler", "candidate"}, "invalid launch observation")
        found[key] = trace
    return found


def conflict(ev):
    row = review(ev, "STOPPED",
                 ("admitsZero", "excludesZero", "witness", "impact", "stop",
                  "domainReview", "verificationReview"), ("witness",))
    events = activity(ev, {"stop": {"answerSha256": ev.files["answer.txt"]}})
    need(packed(row["witness"]) == b"0", "wrong minimal witness")
    need(set(events) == {"stop"} and not events["stop"]["launches"] and not events["stop"]["accepted"],
         "unexpected execution or acceptance")
    return {"reviewer": row["reviewer"], "review": row["decision"], "witness": 0}


def reproduction(ev, pin, openapi_pin):
    info = ev.data("comparison.json", ("reference", "candidate", "paths", "elfDifference"))
    rows = [info["reference"], info["candidate"]]
    for item in rows:
        record(item, ("runId", "workspace", "clean", "sdkSha256", "elfSha256"))
        need(identifier(item["runId"]) and identifier(item["workspace"]) and item["clean"] is True
             and is_sha(item["sdkSha256"]) and is_sha(item["elfSha256"]), "missing clean snapshot")
    old, new = rows
    need(new["runId"] == ev.run_id != old["runId"] and old["workspace"] != new["workspace"]
         and old["sdkSha256"] == new["sdkSha256"] and new["elfSha256"] == pin,
         "reused run, mixed SDK or publication mismatch")
    if old["elfSha256"] != pin:
        need(nonempty(info["elfDifference"]), "unexplained binary difference")
    else:
        need(info["elfDifference"] is None, "inconsistent binary comparison")
    snapshots = [ev.subset(prefix + "/") for prefix in ("reference", "candidate")]
    need(snapshots[0] and snapshots[0] == snapshots[1], "snapshot paths or bytes differ")
    paths = record(info["paths"], ("ir", "openapi", "sources", "bindings", "claims", "decisions"))
    names = {safe_path(path) for path in paths.values()}
    need(len(names) == len(paths) and names <= snapshots[0].keys()
         and all(paths[key].startswith("generated/") for key in ("ir", "openapi", "sources"))
         and paths["bindings"].startswith(("generated/", "project/policy/"))
         and snapshots[0][paths["openapi"]] == openapi_pin, "incomplete deterministic outputs")
    need("project/api.toml" in snapshots[0] and any(k.startswith("project/policy/") for k in snapshots[0]),
         "missing project declaration or policy")
    for path in names:
        need(ev.data("candidate/" + path), "empty required artifact")
    decision = record(ev.data("candidate/" + paths["decisions"]), ("proof", "test", "accepted"))
    need(decision["proof"] == "PROVED" and decision["test"] == "PASS"
         and decision["accepted"] is True, "non-accepting reproduction")
    return {"reference": old, "candidate": new, "comparedFiles": len(snapshots[0]),
            "elfDifference": info["elfDifference"]}
