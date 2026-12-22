"""Read-only replay of one authenticated, closed commissioning capture.

The trusted controller authenticates the archive externally. Nothing here
executes a guest program or authorizes use of the resulting cache.
"""

import json
import re

from common import checksum, parse, read, require, sha, tree, write
from toolchain.iteration.appliance import inventory
from toolchain.iteration.loopback import commission_audit as audit
from toolchain.iteration.loopback import commission_evidence as evidence
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback import prepare
from toolchain.iteration.loopback import reload_review as q
from toolchain.iteration.loopback import rust_review as core

ORIGINAL = "a1cbcf72a08ede02ea61c5d8c448b4286be343e1d1e29cf276623265ecc567a9"
SOURCE = "adc9bb228432da4aafc8f5c5cf3b06b342866744"


def registry_digest(image, revision):
    data = {"image": image, "revision": revision, "starter": "examples/hello", "policies": [
        "reviews/hello.json", "reviews/hello-edited.json", "reviews/iteration-baseline.json",
        "reviews/iteration-edited.json", "reviews/iteration-repair.json",
    ]}
    return policy.sha(json.dumps(data, sort_keys=True).encode() + b"\n")


def sources(out, guard, *, approval=None, program=None):
    require(approval is None or program is None, "conflicting worker exercise")
    controls = out / "controls"
    pin = checksum(guard["planSha256"])
    plan = read(controls / "plan.json", pin)
    lock = read(out / "sdk.lock.json", plan["sdkLockSha256"])
    component = plan["workerProgram" if program else "workerCommission"]["componentsSha256"]
    settings = read(out / "worker-components.json", component)
    marker = q.raw(controls / "experiment.txt")
    restoring = approval is not None
    if program:
        from toolchain.iteration.loopback import worker_review

        worker_review.preflight(out, plan, marker, program)
    elif restoring:
        from toolchain.iteration.loopback import restore_profile as restore

        restore.check(plan, marker, lock, settings, q.raw(out / "worker-restore.json"),
                      q.raw(out / "worker-cache.json"), approval)
    else:
        policy.check(plan, marker, lock, settings)
    base = prepare.REPO
    inputs = {k: sha(base / k) for k in policy.CONFIG}
    inputs["edit.json"] = sha(prepare.FIXTURE)
    inputs["experiment.txt"] = policy.sha(marker)
    q.exact(plan["inputs"], inputs, "wrong controller inputs")
    q.exact(tree(controls), {**inputs, "plan.json": pin}, "different launch files")
    q.exact(read(out / "controls.json"), tree(controls), "changed launch roster")
    tools = [*prepare.NATIVE_TOOLS, prepare.HERE / "commission.py", prepare.HERE / "commission_profile.py"]
    if program:
        tools = [*prepare.NATIVE_TOOLS, prepare.HERE / "worker_observer.py",
                 prepare.HERE.parent / "graph_wire.py"]
    if restoring:
        tools.extend([prepare.HERE / "restore_run.py", prepare.HERE / "restore_profile.py"])
    q.exact(plan["loopbackProbe"]["tools"], {p.name: sha(p) for p in tools}, "wrong guest tools")
    q.fields(read(out / "worker.json"), {"controller": plan["revision"], "runId": plan["session"],
                                         "job": "program" if program else "restore" if restoring else "commission"},
             "unrelated commissioning job")
    assembly = read(out / "assembly.json")
    q.fields(assembly, {
        "format": "proven.commission-assembly.v1", "mode": "program" if program else "restoration" if restoring else "commission",
        "signed": False, "releaseCredit": False, "baseReceiptSha256": ORIGINAL,
        "baseRevision": SOURCE, "planSha256": policy.PROPOSAL, "componentsSha256": component,
        "cliSha256": plan["cliSha256"], "sdkLockSha256": plan["sdkLockSha256"],
        "compilerSha256": policy.PRISTINE,
    }, "wrong unsigned assembly")
    q.fields(assembly["identity"], {"revision": plan["revision"], "attempt": 1,
                                    "runId": plan["session"]}, "different assembly identity")
    original = read(out / "original/build.json", ORIGINAL)
    q.fields(original, {"cliSha256": settings["plan"]["cliSha256"],
                        "sdkLockSha256": settings["plan"]["sdkLockSha256"],
                        "signed": False, "mode": "preflight"}, "different original")
    initial = read(out / "original/sdk.lock.json", original["sdkLockSha256"])
    q.exact(lock["origin"], {**initial["origin"], "sourceRevision": plan["revision"]},
            "different original SDK")
    q.fields(lock["origin"], {"compilerSha256": q.COMPILER, "bazelSha256": q.h.BAZEL},
             "different bootstrap")
    extras = {"lib/worker", "lib/worker/upstream", "lib/worker/engine", "share/locks/worker.json"}
    if restoring:
        q.fields(assembly, {"restoreSha256": plan["workerRestoration"]["restoreSha256"],
                            "authorizationSha256": approval}, "different assembly permission")
        extras.update({"lib/worker-cache", "share/locks/worker-cache.json", "share/locks/worker-restore.json"})
    if program:
        extras.update({"lib/worker-cache", "share/locks/worker-cache.json", "share/locks/worker-library.json"})
    entries = lock["entries"]
    operator = "bin/proven-prepare"
    before = {k: v for k, v in entries.items() if k not in extras and not k.startswith("lib/worker/upstream/")
              and not ((restoring or program) and k.startswith("lib/worker-cache/"))}
    registry = "share/projects.json"
    image = original["identity"]["image"]
    q.exact(initial["entries"][registry], {"kind": "file", "executable": False,
            "sha256": registry_digest(image, SOURCE)}, "different base registry")
    revised = {"kind": "file", "executable": False, "sha256": registry_digest(image, plan["revision"])}
    q.exact(before, {**initial["entries"], registry: revised, operator: {
        "kind": "file", "executable": True, "sha256": checksum(assembly["operatorSha256"]),
    }}, "changed base entries")
    measured = inventory.expected(plan, lock)
    q.fields(guard["inventory"], {"members": len(measured),
                                  "inventorySha256": inventory.digest(inventory.encode(measured))},
             "different measured SDK")
    bundle = {k[6:]: checksum(v["sha256"]) for k, v in entries.items()
              if k.startswith("share/") and v["kind"] == "file"}
    control = read(controls / "edit.json")
    starter = q.subset(bundle, "templates/hello/")
    source = q.subset(bundle, "examples/hello-edited/")
    require(q.typed(control) == q.FIXTURE and starter and starter == q.subset(bundle, "examples/hello/")
            and all(starter[k] == m["before"] for k, m in control["edit"].items())
            and source == {**starter, **{k: policy.sha(m["text"].encode())
                                         for k, m in control["edit"].items()}},
            "different authorized edit or templates")
    return pin, plan, bundle, starter, source


def generation(out, plan, bundle, starter, source):
    result = out / "result"
    command, new = core.launch(result, "new", 0)
    q.timebox(command)
    folder = result / "generate-baseline"
    generated = read(folder / "command.json")
    reply = read(folder / "stdout")
    q.fields(generated, {"argv": [core.CLI, "openapi", "--check", "--json"], "cwd": core.APP,
                         "environment": {**core.ENV, "TMPDIR": "/work/guest/tmp"}, "exit": 0},
             "different fresh generation")
    require(q.positive(generated["stopNs"]) - q.positive(generated["startNs"])
            == q.positive(generated["elapsedNs"]), "wrong generation interval")
    for step, value, files, mode, outcome in [
        ("new", new, starter, "new", "CREATED"),
        ("generate-baseline", reply, source, "openapi", "MATCH"),
    ]:
        q.lines(result / step / "stdout", 1)
        snapshot = q.typed(["hello", "general-v1", files, bundle, plan["revision"], plan["cliSha256"]])
        q.fields(value, {**q.NO_CLAIM, "command": mode, "schemaVersion": 1, "projectId": "hello",
                         "result": outcome, "exit": 0, "snapshot": snapshot, "diagnostics": [],
                         "complete": None}, "unexpected starter, generation or verdict")
    require(new["runId"] is None and not new["artifacts"] and new["data"]["projectPath"] == core.APP
            and len({q.token(new["invocationId"]), q.token(reply["invocationId"]),
                     q.token(reply["runId"])}) == 3, "reused run or different starter")
    q.exact(reply["data"], {"checked": True, "file": "out/" + reply["runId"] + "/openapi.json"},
            "unexpected openapi result")
    inputs = read(result / "inputs.json")
    require(q.typed(inputs) == policy.INPUTS and inputs["app"] == read(folder / "files.json")
            and q.typed(inputs["app"]) == q.h.EDITED[0]
            and inputs["runtime"] == q.subset(bundle, "runtime/"), "unrelated generation inputs")
    record = evidence.generated(out, plan, bundle, source, reply, generated, inputs)
    return command, generated, inputs, record


def launch(result, admission, drain, pin, initial, generated):
    folder = result / "commission"
    host = read(result / "host.json")
    q.fields(host, {"interfaces": [[1, "lo"]], "networkNamespace": admission["observer"]["network"],
                    "clock": "CLOCK_MONOTONIC", "tracerPid": 0}, "unexpected observer context")
    require(host["machine"][0] == "Linux" and host["machine"][-1] == "x86_64"
            and "avx2" in host["flags"].split(), "wrong execution host")
    ready = read(result / "ready.json")
    q.exact(ready, {**admission, "atNs": q.positive(ready["atNs"])}, "nonempty pre-build state")
    request = {"argv": policy.COMMAND, "environment": core.ENV, "cwd": "/work/module"}
    q.exact(read(folder / "invocation.json"), request, "different CLI")
    physical = read(folder / "command.json")
    start, stop = q.timebox(physical)
    launch_record = {k: physical[k] for k in ("task", "startNs", "wallStartNs")}
    q.exact(read(folder / "launch.json"), launch_record, "different CLI launch")
    q.exact(physical, {**request, **launch_record, "exit": 0, "stopNs": stop, "elapsedNs": stop - start,
                       "wallStopNs": physical["wallStopNs"]}, "different CLI exit or caller")
    observed = read(folder / "observed.json")
    q.fields(observed, {"releaseCredit": False, "signed": False, "planSha256": pin}, "wrong pilot")
    server = q.transport(read(folder / "transport.json"), admission, observed, [],
                         {**physical, "receivedNs": stop})
    require(admission["atNs"] < initial["startNs"] < initial["stopNs"] <= generated["startNs"]
            < generated["stopNs"] <= ready["atNs"] < start < stop <= q.positive(observed["observerDoneNs"])
            < drain["drained"]["javaExitObservedNs"], "wrong generation, build or drain order")
    seen = {1, admission["peer"]["ids"][0], q.task(initial["task"], admission["observer"]),
            q.task(physical["task"], admission["observer"]), server["pid"]}
    require(len(seen) == 5, "repeated launcher identity")
    return observed, physical, server, seen


def transport(out, plan, admission, measurement, drain, observed, physical, server, seen, inputs, record,
              *, restoration=False):
    native = out / "native"
    inventory_row = read(out / "native-inventory.json")
    q.fields(inventory_row, {"signed": False, "releaseCredit": False, "unexpected": [],
                             "files": tree(native)}, "ambiguous native evidence")
    retained = inventory_row["files"]
    require({k for k in retained if not k.startswith("broker/")} == {record}, "foreign product state")
    q.members(native / "broker", ("requests", "shutdown"))
    broker = q.Broker(native, plan, admission, measurement, seen)
    before, elapsed, events, directories = physical["wallStartNs"], 0, [], []
    for (key, checksum_value), role in zip(observed["commands"], ["graph", "upstream"], strict=True):
        require(re.fullmatch(core.UUID, key), "invalid invocation")
        path = native / "broker/requests" / key
        logs = {role + "/" + k: v for k, v in tree(path).items()}
        row, event = broker.request(key, role, 0, physical, server, inputs, before, logs,
                                    commission=not restoration)
        require(broker.requests[-1] == [key, checksum_value], "changed commissioning receipt")
        before = row["stopNs"]
        elapsed += row["elapsedNs"]
        events.append(event)
        directories.append(path)
    require(elapsed <= physical["elapsedNs"], "overlapping broker clock")
    q.members(native / "broker/requests", [k for k, _ in broker.requests])
    broker.close(physical, drain, physical["stopNs"])
    return broker, events, directories, row, elapsed


def requests(out, plan, admission, measurement, drain, observed, physical, server, seen, inputs, record):
    broker, events, directories, row, elapsed = transport(
        out, plan, admission, measurement, drain, observed, physical, server, seen, inputs, record)
    graph, upstream = broker.requests
    [line] = q.lines(out / "result/commission/stdout", 1)
    q.exact(parse(line), {
        "format": "proven.worker-library-observation.v1", "releaseCredit": False,
        "graph": graph[0], "graphSha256": graph[1], "upstream": upstream[0],
        "upstreamSha256": upstream[1], "executionSha256": row["files"]["dispatch.json"],
    }, "wrong reported observation")
    details, products = audit.replay(directories[0] / "program.json", directories[1], row, seen)
    q.exact(read(out / "commission-products.json"), products, "different physical library files")
    evidence.commission_aliases.verify(out, directories[0] / "program.json", products)
    counts = evidence.cache(read(out / "commission-cache.json"), products, details["cacheActions"])
    return {**details, "receipts": broker.requests, "events": events, "inventory": counts,
            "elapsedNs": elapsed, "server": server, "shutdown": drain}


def inspect(root):
    out = root / "evidence"
    log = q.lines(out / "guest/stdout", 4)
    pin, plan, bundle, starter, source = sources(out, parse(log[0]))
    admission, drain, measurement = q.admitted(out, [x[:-1] for x in log], plan, pin)
    initial, generated, inputs, record = generation(out, plan, bundle, starter, source)
    observed, physical, server, seen = launch(out / "result", admission, drain, pin, initial, generated)
    details = requests(out, plan, admission, measurement, drain, observed, physical,
                       server, seen, inputs, record)
    return {
        "format": "proven.worker-commission-review.v1", "signed": False, "releaseCredit": False,
        "session": plan["session"], "controller": plan["revision"], "planSha256": pin,
        "sdkLockSha256": plan["sdkLockSha256"], "cliSha256": plan["cliSha256"],
        "workerCommission": plan["workerCommission"], "generation": record,
        "stateSha256": sha(out / "generation/state.json"), "cli": physical,
        "status": "REFUSED" if details["unobservedImages"] else "OBSERVED", **details,
    }


def accepted(report):
    require(not report["unobservedImages"] and report["observedImages"] == 51,
            "missing worker image observations, see commission-review.json")
    return report


def review(root):
    report = inspect(root)
    q.exact(read(root / "evidence/commission-review.json"), report, "changed review")
    return accepted(report)


def finish(root):
    evidence.retain(root)
    report = inspect(root)
    write(root / "evidence/commission-review.json", report)
    return accepted(report)
