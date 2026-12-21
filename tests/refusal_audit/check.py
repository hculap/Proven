"""Independent, offline N05 check for the base qualification's T11 observations."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

# Frozen historical controls. Do not select the population or outcomes from a report.
GROUPS = {
    "REVIEW_DRIFT": """access added-binding definition drop-v03 drop-v10 ignored-test input-policy
        input-proof input-source input-spec-import input-test self-approval test-only-induction weaken-ensures""",
    "EVIDENCE_DRIFT": """axiom checked-take code-only dispatch exclusion extra-write ffi graph-only
        input-generated omit-module omit-test partial proved-false publish report stale-bindings stale-goal
        stale-ir stale-oas strengthen-requires unproved validator""",
    "RECEIPT_MISMATCH": "escape-absolute escape-parent mixed mixed-mutation mixed-proof post-build revision subset",
    "RUN_CONFLICT": "conflict-report conflict-test",
    "RUN_SCOPE": "input-generator input-lock",
    "MIXED_SCOPE": "input-setting",
    "ARTIFACT_PATH": "escape-symlink",
    "UNKNOWN_RUN": "replay",
    "ELF_MISMATCH": "elf",
    "OPEN_GOAL": "open",
    "MUTATION_SURVIVED": "survived",
    "TIMEOUT": "timeout",
}
CASES = {name: code for code, names in GROUPS.items() for name in names.split()}
TRIALS = {"open": (4, "proof"), "survived": (5, "mutation"), "timeout": (6, "interface")}
IN_RUN = set(TRIALS) | {"conflict-test"}
UNAVAILABLE = {"input-generator": "RUN_SCOPE", "input-lock": "RUN_SCOPE", "replay": "UNKNOWN_RUN"}
NOTICE = "No earlier build, proof or test is credited."
CHANGED = "Inputs changed during refusal measurement."


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def ordered(mapping):
    return dict(sorted(mapping.items()))


def pin(mapping):
    return sha(wire(ordered(mapping)))


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def subtree(files, prefix):
    return {k[len(prefix):]: v for k, v in files.items() if k.startswith(prefix)}


def checked(path, expected, limit=8 << 20):
    require(path.is_file() and path.absolute() == path.resolve() and path.stat().st_size <= limit,
            "indirect or oversized operator input")
    data = path.read_bytes()
    require(sha(data) == expected, "operator input pin")
    return parse(data)


def policy(path, expected):
    """Hash every regular file. Only decode selected metadata. Never extract or invoke a member."""
    require(path.is_file() and path.absolute() == path.resolve(), "indirect policy file")
    files, meta = {}, {}
    total = retained = 0
    with path.open("rb") as src:
        require(hashlib.file_digest(src, "sha256").hexdigest() == expected, "policy pin")
        src.seek(0)
        with subprocess.Popen(["/usr/bin/zstd", "-dc"], stdin=src, stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=262144) as archive:
                for entry in archive:
                    key = entry.name.removeprefix("./")
                    if entry.isdir():
                        continue
                    total += entry.size
                    require(entry.isfile() and key not in files and "\\" not in key
                            and all(p not in ("", ".", "..") for p in key.split("/"))
                            and len(files) < 20000 and total <= 2 << 30,
                            "nonlocal, duplicate, linked or oversized member")
                    stream = archive.extractfile(entry)
                    if key in {"trusted.json", "verified.stdout"} or re.fullmatch(
                        r"captures/[^/]+/(plan|capture|(?:before|after)/authority|raw/report/request)\.json", key
                    ):
                        retained += entry.size
                        require(retained <= 128 << 20, "oversized metadata")
                        data = stream.read()
                        meta[key], files[key] = parse(data), sha(data)
                    else:
                        files[key] = hashlib.file_digest(stream, "sha256").hexdigest()
            require(not proc.stdout.read(1 << 20).strip(b"\0") and not proc.stdout.read(1)
                    and proc.wait() == 0, "policy compression or trailing data")
    return files, meta


def source_id(grant, rules, sources):
    return sha(wire([rules["project"], rules["profile"], ordered(sources), ordered(grant["bundleFiles"]),
                     grant["revision"], grant["cliSha256"]]))


def world(grant, rules, sources, generated):
    # The settings tuple contains a schema-ordered record, unlike sorted file maps.
    keys = ["project", "profile", "baseline", "parents", "added", "publication", "reference", "writable",
            "approvedEdits", "required", "b15", "tests", "mutations", "claims", "operator"]
    record = {"parents": [], "added": [], "approvedEdits": [], "operator": None, **rules}
    settings = [grant["image"], grant["revision"], {k: record[k] for k in keys},
                sorted(grant["mcp"]), grant["timeoutSeconds"]]
    tools, bundle = grant["prepared"], grant["bundleFiles"]
    result = {
        "toolchain/cli": grant["cliSha256"],
        "toolchain/library.lock.json": bundle["toolchain/library.lock.json"],
        "toolchain/acceptance.lock.json": bundle["toolchain/cycle/acceptance.lock.json"],
        "toolchain/bazel": tools["bazelSha256"],
        "toolchain/cache": sha(wire([ordered(tools["cacheInputs"]), tools["archiveSha256"]])),
        "toolchain/settings": sha(wire(settings)),
    }
    for prefix, rows in (("authority", bundle), ("project", sources), ("generated", generated)):
        result.update({f"{prefix}/{k}": v for k, v in rows.items()})
    if not generated:
        result["scope/generated-absent"] = sha(b"source only")
    return result


def refusal(grant, rules, sources, authority, anchor, original, supplied):
    files = world(grant, rules, sources, subtree(supplied, "generated/"))
    files.update({"toolchain/authority": authority, "request/source-id": source_id(grant, rules, sources)})
    if anchor:
        files["request/anchor.json"] = anchor
    if supplied:
        files["request/file-index"] = pin(supplied)
        for key in original.keys() | supplied.keys():
            changed = original.get(key) != supplied.get(key)
            if changed and key in original:
                files["expected/" + key] = original[key]
            if key in supplied and not key.startswith("generated/") and (changed or key.startswith("bin/")):
                files["submitted/" + key] = supplied[key]
    return files


def operator(root, index, rules, grant, name, run):
    """The escrowed T12 trees are independent of the T11 refusal outputs."""
    if name not in IN_RUN | {"conflict-report"}:
        pilot = subtree(index, "pilots/json/")
    else:
        role = "json-" + name if name in TRIALS else name
        key = f"frozen/{role}.tar.zst.files.json"
        pilot = checked(root / key, index[key])
    files = subtree(pilot, f"final/project/out/{run}/")
    bundle = subtree(pilot, "final/bundle/")
    sources = {k: v for k, v in subtree(pilot, "final/project/").items() if not k.startswith("out/")}
    require(sources == grant["reviewed"] and bundle == grant["bundleFiles"], "pilot input tree")
    inputs = world(grant, rules, sources, subtree(files, "generated/"))
    private = sha(wire([grant["application"], rules["project"], rules["profile"],
                        ordered(bundle), grant["revision"]]))
    record = {"runId": run, "project": rules["project"], "privateId": private,
              "sourceId": source_id(grant, rules, sources), "inputsSha256": pin(inputs), "files": ordered(files)}
    anchor = pilot[f"final/private/records/{run}.json"]
    require(files and sha(wire(record) + b"\n") == anchor, "operator record does not bind pilot bytes")
    return files, inputs, anchor, pilot["authority.json"]


def predict(name, case, files, meta, base, rules, index, root, baseline):
    before, after = (subtree(files, p + "/") for p in ("before", "after"))
    edits = {k: [before.get(k), after.get(k)] for k in before.keys() | after.keys()}
    require(edits and edits == case["changes"] and all(a != b for a, b in edits.values()), "fixture bytes")
    grant = dict(base, reviewed=base["reviewed"].copy(), bundleFiles=base["bundleFiles"].copy())
    sources = base["reviewed"].copy()
    if "authority.json" in edits:
        require(before["authority.json"] == baseline[3], "prior grant")
        changed = meta["after/authority.json"]
        if name in ("input-setting", "timeout"):
            grant["timeoutSeconds"] = changed["timeoutSeconds"]
        else:
            grant["bundleFiles"].update(subtree(after, "bundle/"))
        require(grant == changed and grant != base, "unexpected grant change")
    if name == "open":
        grant["reviewed"].update(after)
    if name == "survived":
        grant["bundleFiles"].update(after)
    special = name in IN_RUN | {"conflict-report"}
    original, inputs, anchor, grant_pin = (
        operator(root, index, rules, grant, name, case["runId"]) if special else baseline
    )
    authority = sha(json.dumps(grant, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    require(authority == grant_pin if special else authority == after.get("authority.json", grant_pin),
            "reconstructed grant")
    require(meta["plan.json"]["authoritySha256"] == meta["raw/report/request.json"]["grantSha256"]
            == authority, "grant attribution")
    if name in IN_RUN:
        published = subtree(files, f"out/{case['runId']}/")
        require(all(original[k] == v for k, v in published.items()), "in-run pilot output")
        return inputs, source_id(grant, rules, grant["reviewed"])
    supplied = original.copy()
    prefix = f"out/{case['runId']}/"
    if name == "replay":
        require(not before and subtree(after, prefix) == original, "incomplete replay")
        require(f"pilots/json/final/private/records/{case['runId']}.json" not in index, "issued replay ID")
    else:
        for path, (old, new) in edits.items():
            if path in ("authority.json", "invocation.json"):
                continue
            if path.startswith("bundle/"):
                require(old == base["bundleFiles"][path[7:]], "previous operator input")
                continue
            store, key = (supplied, path[len(prefix):]) if path.startswith(prefix) else (sources, path)
            require(old == store.get(key), "previous file identity")
            if new is None:
                del store[key]
            else:
                store[key] = new
    if name == "elf":
        require(supplied["bin/inventory"] == original["tests/counts/link/products/inventory"]
                != original["bin/inventory"], "swapped executable provenance")
    if name == "omit-module":
        require(not after and set(before) == {prefix + "generated/app/specs/Generality.antt"}, "omitted module")
    if name in UNAVAILABLE:
        anchor, supplied = None, {}
    if name == "escape-symlink":
        require(after == {prefix + "tests/independent/result.json": sha((base["application"] + "/api.toml").encode())},
                "symbolic link fixture")
        supplied = {}  # The fixture records link text. There are no measured target bytes.
    expected = refusal(grant, rules, sources, authority, anchor, original, supplied)
    return expected, expected["request/source-id"]


def check_maps(inputs, before, after, limitations):
    require(before and after, "empty expectation")
    mismatched = []
    for field, digest, expected in (("files", "sha256", before), ("after", "afterSha256", after)):
        require(inputs[digest] == pin(inputs[field]), field + " map digest")
        if inputs[field] != expected:
            mismatched.append(f"{field} ({len(inputs[field])} observed, {len(expected)} expected)")
    require(not mismatched, "map mismatch in " + " and ".join(mismatched))
    require((CHANGED in limitations) == (before != after), "input drift limitation")


def no_credit(name, report, reply):
    checks, build = report["checks"], report["build"]
    require(not report["operations"] and not report["properties"] and not report["run"]["linkedRuns"]
            and all(build[k] == [] for k in ("actions", "labels", "axioms", "exclusions", "evidence"))
            and all(build[k] is None for k in ("exit", "verdictSha256", "publishedSha256", "executedSha256"))
            and build["typeStatus"] == build["safetyStatus"] == "UNVERIFIED", "prior action or proof credited")
    require(all(checks[k] == [] for k in ("tests", "mutations", "assumptions", "present"))
            and checks["checkerReceipt"] is checks["bridge"] is None
            and checks["original"] == checks["expanded"] == "NOT_RUN"
            and all(item["status"] == "PENDING" and not item["evidence"]
                    for item in [*checks["gates"].values(), *checks["additions"].values(), *checks["reviews"]])
            and reply["elf"] is reply["sha256"] is reply["proof"] is None and not reply["contracts"],
            "prior check credited")
    limits = checks["limitations"]
    require(any(NOTICE in item for item in limits) and reply["limitations"] == limits, "observation notice")
    missing = []
    if name in UNAVAILABLE:
        missing = [f"Refusal measurement unavailable for the requested run's independent record ({UNAVAILABLE[name]})"]
    if name == "escape-symlink":
        missing = ["Refusal measurement unavailable for the requested run's direct files (INDIRECT_INPUT)"]
    require([line for line in limits if line.startswith("Refusal measurement unavailable")] == missing,
            "unavailable scope")


def verify(name, case, score, files, meta, revision, expected, snapshot):
    code, (status, phase) = CASES[name], TRIALS.get(name, (3, "policy"))
    commands = meta["capture.json"]["commands"]
    stages = [["preflight", 0 if name in IN_RUN | {"conflict-report"} else 3]]
    if name in IN_RUN:
        stages.append(["test" if name == "conflict-test" else "trial", status])
    stages.append(["report", status])
    require(score["captureSha256"] == files["capture.json"] and case == meta["plan.json"]["case"]
            and score["expected"] == score["actual"] == status and score["cause"]["code"] == code
            and score["outcomes"] == stages == [[c["stage"], c["status"]] for c in commands]
            and score["codeRuns"] == sum(c["codeRuns"] for c in commands)
            and (name in TRIALS or all(c["codeRuns"] == 0 for c in commands)),
            "case, command or expected outcome")
    event, run = commands[-1], case["runId"]
    if name.startswith("conflict-"):
        require(commands[1]["envRunId"] and commands[1]["envRunId"] != run, "missing run conflict")
    require(event["argv"] == meta["raw/report/request.json"]["argv"]
            and event["argv"][1:5] == ["report", "--strict", "--run-id", run]
            and event["codeRuns"] == 0 and event["exit"] == status, "report request")
    for field, path in (("reportJson", "report.json"), ("reportMd", "report.md"),
                        ("diagnostics", "diagnostics.jsonl"), ("stdout", "stdout"), ("stderr", "stderr")):
        require(sha(event[field].encode()) == files["raw/report/" + path], "raw " + path)
    report, reply = parse(event["reportJson"]), parse(event["stdout"])
    info, inputs, logs = report["run"], report["inputs"], report["diagnostics"]
    require(reply["data"]["report"] == report and reply["snapshot"] == snapshot
            and reply["runId"] == info["runId"] == score["runId"] == run
            and reply["invocationId"] == info["invocationId"] != run
            and info["commit"] == case["commit"] == revision and info["scope"] == "STANDALONE"
            and info["profile"] == "base" and reply["projectId"] == "inventory" and info["target"] == "//app:inventory"
            and info["status"] == reply["decision"] == reply["result"] == "REJECTED" and reply["complete"] is False
            and reply["exit"] == status, "report attribution")
    tools = info["toolchain"]
    require(tools["digests"]["Proven CLI"] == expected["toolchain/cli"]
            and tools["digests"]["Proven policy"] == expected["authority/reviews/inventory-ci.json"]
            and tools["digests"]["Prepared Bazel"] == expected["toolchain/bazel"], "tool identity")
    require(logs == reply["diagnostics"] == [parse(s) for s in event["diagnostics"].splitlines()]
            and (logs[0]["code"], logs[0]["phase"], logs[0]["exit"], logs[0]["severity"])
            == (code, phase, status, "error"),
            "primary diagnostic")
    out = subtree(files, f"out/{run}/")
    artifacts = {a["path"]: a["sha256"] for a in reply["artifacts"]}
    required = {"report.json", "report.md", "inputs.json", "diagnostics.jsonl"}
    require(out == event["outputs"] and all(artifacts[k] == out[k] for k in required)
            and (name in IN_RUN or out == artifacts)
            and all(out[k] == files["raw/report/" + k] for k in ("report.json", "report.md", "diagnostics.jsonl"))
            and out["inputs.json"] == sha(wire(inputs) + b"\n"), "published copies or sidecar")
    for label, digest in (("Input", inputs["sha256"]), ("After", inputs["afterSha256"])):
        require(event["reportMd"].splitlines().count(f"| {label} SHA-256 | {digest} |") == 1, "Markdown map")
    inline = report["checks"]["inlineLog"]
    require(inline and all(d["logRef"] in out if d["logRef"] else name == "conflict-test" for d in logs),
            "missing diagnostic log")
    if name in IN_RUN:
        require("refusalRoot" not in reply["data"] and reply["freshness"] == "CURRENT", "in-run provenance")
    else:
        require(reply["freshness"] == "STALE" and reply["data"]["refusalRoot"].endswith("/out/" + run)
                and out["refusal.jsonl"] == sha(inline.encode()), "refusal provenance")
    check_maps(inputs, expected, expected, report["checks"]["limitations"])
    if name not in IN_RUN:
        no_credit(name, report, reply)
        version = tools["versions"].get("Proven CLI")
        require(version and tools["generator"] == f"{version} at {revision}", "CLI version")


def audit(args):
    root = args.records
    files, meta = policy(args.policy, args.policy_sha256)
    index = checked(root / "workflows.tar.zst.files.json", args.index_sha256)
    base = meta["captures/input-setting/before/authority.json"]
    require(base["revision"] == args.revision and re.fullmatch("[0-9a-f]{40}", args.revision), "revision")
    key = "pilots/json/final/bundle/reviews/inventory-ci.json"
    rules = checked(root / key, index[key])
    plan, summary = meta["trusted.json"], meta["verified.stdout"]
    require(set(plan["cases"]) == set(summary["cases"]) == set(CASES)
            and summary["exit"] == 0 and summary["planSha256"] == files["trusted.json"]
            and {k.split("/")[1] for k in files if k.startswith("captures/")} == set(CASES) | {"baseline"},
            "T11 coverage or plan")
    run = plan["baseline"]["runId"]
    baseline = operator(root, index, rules, base, "baseline", run)
    require(baseline[3] == files["captures/input-setting/before/authority.json"]
            and all(v == baseline[0][k] for k, v in subtree(files, "captures/baseline/").items()
                    if k != "pilot.json"), "pilot cross-check")
    failed, counts = {}, {"refusals": 0, "inRun": 0}
    for name in sorted(CASES):
        case = plan["cases"][name]
        prefix = f"captures/{name}/"
        local, records = subtree(files, prefix), subtree(meta, prefix)
        try:
            if name not in IN_RUN | {"conflict-report", "replay"}:
                require(case["runId"] == run, "wrong requested run")
            expected, snapshot = predict(name, case, local, records, base, rules, index, root, baseline)
            verify(name, case, summary["cases"][name], local, records, args.revision, expected, snapshot)
            counts["inRun" if name in IN_RUN else "refusals"] += 1
        except ValueError as exc:
            failed[name] = str(exc) if type(exc) is ValueError else "invalid JSON"
    print(json.dumps({"revision": args.revision, "policySha256": args.policy_sha256,
                      "indexSha256": args.index_sha256, "verified": counts, "failed": failed}, sort_keys=True))
    return int(bool(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("records", type=Path)
    for option in ("revision", "policy-sha256", "index-sha256"):
        parser.add_argument("--" + option, required=True)
    try:
        sys.exit(audit(parser.parse_args()))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, tarfile.TarError) as err:
        print("Incomplete or invalid evidence", type(err).__name__, file=sys.stderr)
        sys.exit(2)
