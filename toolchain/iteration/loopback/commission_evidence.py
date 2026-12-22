"""Small detached evidence from an already closed, disposable commission."""

import os
import re
import shutil

from common import checksum, digest, direct, fresh, local, read, require, sha, tree, write
from toolchain.iteration.loopback import commission_audit as audit
from toolchain.iteration.loopback import commission_aliases
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback import reload_review as q
from toolchain.iteration.loopback import rust_review as core

DOCUMENTS = ("bindings.json", "ir.json", "instance.json", "sources.json", "openapi.json")
REPORTS = ("diagnostics.jsonl", *DOCUMENTS, "state.json")
CHECKER = {"final.json", "identities.json", "invocation.json", "process.json", "receipt.json",
           "session.json", "stderr", "stdin", "stdout"}
RC = (b"common --repo_env=CC=/sdk/bin/cc\ncommon --repository_cache=/sdk/lib/repos\n"
      b"common --repo_contents_cache=/work/guest/home/repos\ncommon --repository_disable_download\n")
PATH = re.compile(r"(ac|cas)/([0-9a-f]{2})/([0-9a-f]{64})")


def config(controls):
    files = {k: q.raw(controls / k) for k in policy.CONFIG}
    require(files["MODULE.bazel"].count(b"upstream/rattle") == 1, "wrong upstream module")
    files["MODULE.bazel"] = files["MODULE.bazel"].replace(b"upstream/rattle", policy.MIRROR.encode())
    files[".bazelrc"] += RC
    return files


def copy(source, destination, selected):
    require(0 < len(selected) <= 512, "unexpected generation size")
    total = 0
    for name in sorted(selected):
        path = direct(local(source, name))
        meta = path.lstat()
        total += meta.st_size
        require(meta.st_uid == os.getuid() and meta.st_nlink == 1 and total <= 32 << 20,
                "excessive or indirect generation evidence")
        target = local(destination, name)
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with path.open("rb") as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        require(sha(target) == checksum(selected[name]) == sha(path), "changed generation")


def generation_names(source, inputs, request, checks):
    require(len(checks) == 2 and len(set(checks)) == 2, "wrong generation control count")
    names = {*REPORTS, "binding-audit.json", "world.json", "commands/" + request + ".json"}
    names.update("generated/" + k for k in DOCUMENTS)
    names.update("generated/app/" + k for k in inputs["app"])
    names.update("source/" + k for k in source)
    for check in checks:
        require(re.fullmatch(r"acceptance/[1-9][0-9]*/receipt\.json", check), "unsafe authority")
        names.update(check.removesuffix("receipt.json") + key for key in CHECKER)
    return names


def retain(root, *, restoration=False):
    state, out = root / "state", root / "evidence"
    plan = read(out / "controls/plan.json")
    lock = read(out / "sdk.lock.json", plan["sdkLockSha256"])
    source = {k.removeprefix("share/examples/hello-edited/"): v["sha256"]
              for k, v in lock["entries"].items()
              if k.startswith("share/examples/hello-edited/") and v["kind"] == "file"}
    inputs = read(out / "result/inputs.json")
    require(q.typed(inputs) == policy.INPUTS, "not the approved generated pair")
    manifest = {k: digest(v) for k, v in config(out / "controls").items()}
    workspace = fresh(out / "workspace")
    for group in ("app", "runtime"):
        q.exact(tree(state / "module" / group), inputs[group], "changed package")
        manifest.update({group + "/" + k: v for k, v in inputs[group].items()})
    copy(state / "module", workspace, manifest)
    reply = read(out / "result/generate-baseline/stdout")
    run_id = q.token(reply["runId"])
    directory = state / "guest/my-api/out"
    q.members(directory, [run_id])
    run = direct(directory / run_id, True)
    record = read(out / "native" / core.private(plan["sdkLockSha256"]) / "records" / (run_id + ".json"))
    files = record["files"]
    checks = read(run / "state.json")["checkerReceipts"]
    require(files.keys() == generation_names(source, inputs, q.token(reply["invocationId"]), checks),
            "unrelated or missing generation file")
    q.exact(tree(run), files, "unrelated files in generation")
    copy(run, fresh(out / "generation"), files)
    if restoration:
        require(not os.path.lexists(state / "actions"), "unexpected compiler dispatch")
    else:
        q.members(state / "actions", ["lanes"])
        q.members(state / "actions/lanes", [])
    products = state / audit.EXEC.removeprefix("/work/") / audit.PREFIX
    commission_aliases.collect(out, products)
    write(out / "commission-cache.json", tree(state / "cache"))


def cache(items, products, keys):
    require(type(items) is dict and 56 < len(items) <= 100000, "wrong disk-cache inventory")
    index, cas = set(), set()
    for path, digest_value in items.items():
        match = PATH.fullmatch(path)
        require(match and match[2] == match[3][:2] and checksum(digest_value), "wrong cache path")
        if match[1] == "ac":
            index.add(match[3])
        else:
            require(match[3] == digest_value, "wrong content-addressed blob")
            cas.add(digest_value)
    require(len(index) == 56 and index == keys.keys()
            and products and set(products.values()) <= cas | {digest(b"")},
            "different cache action count or missing products")
    return {"ac": len(index), "cas": len(cas), "products": len(products),
            "cacheSha256": q.typed(items), "productsSha256": q.typed(products)}


def generated(out, plan, bundle, source, reply, command, inputs):
    key, request = q.token(reply["runId"]), q.token(reply["invocationId"])
    workspace, run = out / "workspace", out / "generation"
    wanted = {k: digest(v) for k, v in config(out / "controls").items()}
    for group in ("app", "runtime"):
        wanted.update({group + "/" + k: v for k, v in inputs[group].items()})
    q.exact(tree(workspace), wanted, "wrong compiler target, flags or package pair")
    logs, state = tree(run), read(run / "state.json")
    receipts = state["checkerReceipts"]
    require(logs.keys() == generation_names(source, inputs, request, receipts)
            and q.subset(logs, "source/") == source
            and q.subset(logs, "generated/app/") == inputs["app"]
            and q.subset(logs, "generated/") == state["generated"]
            and all(logs[k] == logs["generated/" + k] for k in DOCUMENTS)
            and not q.raw(run / "diagnostics.jsonl"), "different or pre-built generation")
    q.fields(state, {
        "schemaVersion": 1, "runId": key, "project": "hello", "profile": "general-v1",
        "revision": plan["revision"], "sourceId": reply["snapshot"], "after": state["inputs"],
        "diagnostics": [], "proof": None, "subset": None, "tests": {}, "mutations": {},
        "verifiedTests": False, "verifiedMutations": False,
    }, "wrong generation envelope")
    expected = {"toolchain/cli": plan["cliSha256"], "toolchain/sdk.lock.json": plan["sdkLockSha256"],
                "toolchain/acceptance.lock.json": bundle["locks/acceptance.lock.json"],
                "toolchain/library.lock.json": bundle["locks/library.lock.json"],
                "toolchain/settings": checksum(state["inputs"]["toolchain/settings"])}
    for prefix, section in (("project", source), ("authority", bundle), ("generated", state["generated"])):
        expected.update({prefix + "/" + k: v for k, v in section.items()})
    q.exact(state["inputs"], expected, "different generation authority or SDK")
    pin = q.typed(expected)
    base = core.private(plan["sdkLockSha256"])
    path = base + "/records/" + key + ".json"
    q.exact(read(out / "native" / path), {
        "runId": key, "project": "hello", "sourceId": reply["snapshot"], "files": logs,
        "privateId": q.typed([core.APP, "hello", "general-v1", bundle, plan["revision"]]),
        "inputsSha256": pin,
    }, "unrelated independent OpenAPI receipt")
    item = read(run / "commands" / (request + ".json"))
    q.exact(item, {"command": "openapi", "invocation": request, "runId": key,
                   "source": reply["snapshot"], "inputs": pin, "exit": 0,
                   "elapsedMs": q.positive(item["elapsedMs"])}, "different generation invocation")
    require(item["elapsedMs"] * 1000000 <= command["elapsedNs"], "contradictory OpenAPI interval")
    q.exact(reply["artifacts"], [{"path": name, "sha256": logs[name]} for name in REPORTS],
            "changed or unrelated generated links")
    # OpenAPI has exactly two authorizations and no proof transaction.
    q.checker(run, logs, receipts, failed=True, used=set())
    return path
