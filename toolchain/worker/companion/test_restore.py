"""Unsigned restoration controls. Fixtures cannot approve compiler outputs."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[2]))
from toolchain.worker.companion import restore as r
from toolchain.worker.companion.stage import encode, sha

FIRST = "11111111-2222-4333-8444-555555555555"
NEXT = "11111111-2222-4333-8444-666666666666"


def put(value):
    return encode(value) + b"\n"


def zipped(path, member, payload):
    item = zipfile.ZipInfo(member)
    item.external_attr = 0o100600 << 16
    with zipfile.ZipFile(path, "x") as container:
        container.writestr(item, payload)
    return sha(path.read_bytes())


def package(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, format=tarfile.GNU_FORMAT, mode="w") as archive:
        for name, blob in entries:
            header = tarfile.TarInfo(name)
            if isinstance(blob, bytes):
                header.size = len(blob)
                archive.addfile(header, io.BytesIO(blob))
            else:
                header.type = tarfile.SYMTYPE
                header.linkname = "outside"
                archive.addfile(header)
    return data.getvalue()


def compress(payload):
    return subprocess.run(["/usr/bin/zstd", "-1", "-T1", "-qc"], input=payload, check=True,
                          capture_output=True, timeout=30).stdout


def identity(i, kind, contents, compressed):
    return {"id": i, "name": f"worker-{kind}-1", "zipSha256": contents, "tarSha256": sha(compressed)}


def cache_fixture(home, inputs, client_bytes, corrupt):
    # Exercise the real join with the digest of the local test client.
    payloads = {}
    rows = []
    for i in range(56):
        digest = sha(f"synthetic AC {i}".encode())
        payloads[f"ac/{digest[:2]}/{digest}"] = f"value {i}".encode()
        rows.append({"digest": {"hash": digest, "hashFunctionName": "SHA256"},
                     "targetLabel": f"@@rattle+//test:{i}", "mnemonic": "test"})
    for blob in (client_bytes, b"synthetic compiler output"):
        digest = sha(blob)
        payloads[f"cas/{digest[:2]}/{digest}"] = blob
    source = home / "payloads"
    for path, data in payloads.items():
        dest = source / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    descriptor = {"files": {p: sha(value) for p, value in payloads.items()}}
    archive = home / "library.tar.zst"
    if corrupt:
        (source / next(iter(payloads))).write_bytes(b"changed action entry")
    descriptor["archiveSha256"] = r.cache.pack(source, r.cache.tree(source), archive)
    blob = archive.read_bytes()
    zip_pin = zipped(inputs / "worker-cold.zip", "library.tar.zst", blob)
    raw = b"".join(put(row) for row in rows)
    return identity(3, "cold", zip_pin, blob), descriptor, raw


def fake_journal(plan, approval):
    actions, reports = {}, {}
    for number in range(51):
        name = r.projection.BIN + f"synthetic-{number}"
        process = {"observedImage": True, "compiler": "/sdk/lib/worker/engine", "compilerSha256": r.ENGINE}
        row = {"primary": name, "request": {"driverSha256": r.client.CLIENT},
               "grant": {"project": "hello", "invocation": NEXT, "commandSha256": approval,
                         "planSha256": plan, "compilerSha256": r.ENGINE, "generation": None, "entered": None},
               "completion": {"process": process, "exit": 0, "resultSha256": None}}
        actions[name] = row
        reports[name] = {"receiptSha256": sha(encode(row)), "process": process, "refusal": None}
    return reports, put({"format": "proven.compiler-actions.v1", "invocation": NEXT, "idle": {},
                         "approvalSha256": approval, "commands": actions})


def request(records, graph, plan_pin, previous, log, journal):
    key = FIRST if graph else NEXT
    prefix = r.REQUESTS + key + "/"
    folder = "/work/broker/requests/" + key
    output = "program.json" if graph else "spawns.json"
    files = {"events.jsonl": b"synthetic", "stdout": b"", "stderr": b"",
             output: b"{}" if graph else log}
    if not graph:
        files["dispatch.json"] = journal
    for name, data in files.items():
        records[prefix + name] = data
    command = {"sequence": 1 if graph else 2, "role": "graph" if graph else "upstream",
               "code": 0, "name": "hello", "invocation": key, "previousSha256": previous,
               "inputsSha256": r.INPUTS, "planSha256": plan_pin,
               "cwd": "/work/module", "directory": folder, "output": folder + "/" + output,
               "metadata": folder + "/command.json", "events": folder + "/events.jsonl",
               "stdout": folder + "/stdout", "stderr": folder + "/stderr",
               "environment": {"HOME": "/work/guest/home", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                               "PATH": "/sdk/bin:/usr/bin:/bin", "TZ": "UTC"},
               "files": {k: sha(v) for k,v in files.items()}, "argv": r.arguments(graph, key, folder)}
    records[prefix + "command.json"] = put(command)
    return sha(put(command))


def fixture(root, client_bytes=b"test-client", original=b"test-original", change=None, corrupt=False):
    """Create one synthetic archival control with no proof authority."""
    home = Path(root)
    inputs = home / "inputs"
    inputs.mkdir()
    cold_zip, manifest, log = cache_fixture(home, inputs, client_bytes, corrupt)
    revision = "a" * 40
    sources = b"synthetic controller"
    session = "gh-99-1"
    proposal = json.loads((HERE / "proposal.json").read_bytes())
    worker = {"format": "proven.worker-components.v1", "releaseCredit": False, "plan": proposal,
              "planSha256": r.PLAN, "pristineCompilerSha256": r.storage.ORIGINAL,
              "upstreamSha256": r.storage.SOURCE, "mirrorSha256": r.MIRROR}
    component = sha(put(worker))
    settings = {"format": "proven.worker-commission.v1", "releaseCredit": False, "mode": "cold",
                "inputsSha256": r.INPUTS, "componentsSha256": component,
                "clientSha256": r.client.CLIENT, "engineSha256": r.ENGINE}
    base = {"session": session, "controller": revision, "signed": False, "releaseCredit": False,
            "sdkLockSha256": sha(b"synthetic-sdk"), "cliSha256": sha(b"synthetic-cli"),
            "workerCommission": settings}
    plan = {**base, "format": "proven.iteration.v1", "revision": revision}
    plan_sha = sha(put(plan))
    approval = sha(b"synthetic graph approval")
    commands, journal = fake_journal(plan_sha, approval)
    builder = {"run": 99, "attempt": 1, "revision": revision, "runId": session,
               "ref": "refs/heads/feat/proven-native", "sourcesSha256": sha(sources)}
    build = {"format": "proven.commission-assembly.v1", "mode": "commission", "identity": builder,
             "signed": False, "releaseCredit": False, "cliSha256": base["cliSha256"],
             "baseReceiptSha256": sha(original), "baseRevision": r.SOURCE, "planSha256": r.PLAN,
             "componentsSha256": component, "compilerSha256": r.storage.ORIGINAL,
             "sdkLockSha256": base["sdkLockSha256"]}
    products = {"test": sha(b"synthetic compiler output")}
    ledger = {"format": "proven.commission-ledger.v1", "releaseCredit": False, "restored": False,
              "compilerSha256": r.client.CLIENT, "spawnsSha256": sha(log),
              "upstreamProjectionSha256": sha(b"synthetic projection"),
              "librarySha256": sha(b"synthetic library"), "products": products}
    records = {
        "worker.json": put({"job": "commission", "controller": revision, "runId": session}),
        "original/build.json": original, "before.json": b"stable", "after.json": b"stable",
        "worker-components.json": put(worker), "assembly.json": put(build), "builder/proven.sha256": sources,
        "controls/plan.json": put(plan), "sdk.lock.json": b"synthetic-sdk",
        "worker-cache.json": put(manifest), "commission-cache.json": put(manifest["files"]),
        "commission-products.json": put(products), "commission-projection/projection.json": put(ledger),
    }
    graph = request(records, True, plan_sha, None, log, journal)
    command = request(records, False, plan_sha, graph, log, journal)
    review = {**base, "format": "proven.worker-commission-review.v1", "status": "OBSERVED",
              "planSha256": plan_sha, "unobservedImages": [], "observedImages": 51,
              "dispatchSha256": sha(journal), "graphSha256": sha(b"{}"), "spawnsSha256": sha(log),
              "approvalSha256": approval, "commands": commands,
              "receipts": [[FIRST, graph], [NEXT, command]]}
    review["cacheActions"] = {sha(f"synthetic AC {i}".encode()):
                              {"target": f"@@rattle+//test:{i}", "mnemonic": "test"} for i in range(56)}
    review["inventory"] = {"ac": 56, "cas": 2, "products": 1, "cacheSha256": sha(encode(manifest["files"])),
                           "productsSha256": sha(encode(products))}
    records["commission-review.json"] = put(review)
    log_file = home / "raw"
    log_file.write_bytes(log)
    joined = r.cache.join(manifest["files"], log_file, products, sha(client_bytes))
    links = {"workerSha256": component, "cacheManifestSha256": sha(put(manifest)),
             "projectionSha256": sha(put(ledger)), "reviewSha256": sha(put(review)),
             "dispatchSha256": sha(journal), "commandSha256": command}
    cold = {"format": "proven.commission-cold.v1", "identity": builder, "restored": False,
            "releaseCredit": False, "archiveSha256": cold_zip["tarSha256"], **links, **joined}
    records["commission-cold.json"] = put(cold)
    if change:
        change(records, links)
    entries = [(r.EVIDENCE + name, value) for name, value in sorted(records.items())]
    inventory = b"".join(f"{sha(data)}  {name}\n".encode() for name, data in entries)
    packed = compress(package(entries + [("iteration.sha256", inventory)]))
    envelope = zipped(inputs / "worker-commission.zip", "iteration.tar.zst", packed)
    policy = {
        "format": r.AUTH, "releaseCredit": False, "signed": False, "mode": "restore-only",
        "repository": "hculap/Proven", "workflow": ".github/workflows/worker-commission.yml",
        "run": 99, "attempt": 1, "revision": revision,
        "commission": identity(2, "commission", envelope, packed), "cold": cold_zip,
        "inventorySha256": sha(inventory), "assessmentSha256": sha(b"test only"),
        "coldReceiptSha256": sha(records["commission-cold.json"]), **links,
    }
    auth = home / "test.json"
    auth.write_bytes(put(policy))
    return (auth, sha(put(policy)), inputs, home / "work", home / "fragment"), ledger


@contextlib.contextmanager
def isolated(ledger, *, local_inputs=True):
    # No authenticated cold execution is available to this packaging test.
    # Inject a non-executable test ledger, never a proof implementation.
    def substitute(log, folder, compiler, *, restored):
        if restored is not False or compiler != r.client.CLIENT or not log.is_file():
            raise AssertionError("incorrect projection call")
        folder.mkdir()
        (folder / "projection.json").write_bytes(put(ledger))
        return ledger

    actual_join = r.cache.join

    def miniature(files, log, products, image):
        if image != r.client.CLIENT:
            raise AssertionError("wrong client identity")
        return actual_join(files, log, products, sha(b"test-client"))

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(r.projection, "reconstruct", substitute))
        if local_inputs:
            stack.enter_context(patch.object(r, "BASE", sha(b"test-original")))
            stack.enter_context(patch.object(r.cache, "join", miniature))
        yield


def verify_fragment(args, report):
    auth, approval, inputs, work, fragment = args
    locks = fragment / "share/locks"
    receipt = (locks / "worker-restore.json").read_bytes()
    parsed = json.loads(receipt)
    assert parsed["authorization"] == json.loads(auth.read_bytes())
    assert parsed["authorizationSha256"] == approval
    assert parsed["mode"] == "restore-only" and parsed["format"] == r.INPUT
    assert parsed["releaseCredit"] is parsed["signed"] is parsed["restored"] is False
    assert report["files"] == 58 and report["restoreSha256"] == sha(receipt)
    assert report["releaseCredit"] is False and receipt == put(parsed)
    raw = (locks / "worker-cache.json").read_bytes()
    assert raw == (work / r.EVIDENCE / "worker-cache.json").read_bytes()
    assert sha(raw) == report["workerCacheSha256"]
    assert {p.name for p in locks.iterdir()} == {"worker-restore.json", "worker-cache.json"}
    inventory = {str(f.relative_to(fragment / "lib/worker-cache")): sha(f.read_bytes())
                 for f in (fragment / "lib/worker-cache").rglob("*") if f.is_file()}
    assert inventory == json.loads(raw)["files"]
    assert not list(work.rglob("*.zst"))


class Restoration(unittest.TestCase):
    def refusal(self, change):
        with tempfile.TemporaryDirectory() as home:
            args, ledger = fixture(home, change=change)
            with isolated(ledger), self.assertRaises((ValueError, KeyError)):
                r.stage(*args)
            self.assertFalse((args[-1] / "share/locks/worker-restore.json").exists())

    def test_detached_output(self):
        with tempfile.TemporaryDirectory() as home:
            args, ledger = fixture(home)
            with isolated(ledger):
                result = r.stage(*args)
                verify_fragment(args, result)
                with self.assertRaises(ValueError):
                    r.stage(*args)

    def test_authorization(self):
        with tempfile.TemporaryDirectory() as home:
            args, _ = fixture(home)
            auth = args[0]
            original = json.loads(auth.read_bytes())
            with self.assertRaises(ValueError):
                r.authorization_record(auth, sha(b"unregistered"))
            for key, bad in [
                ("format", "proven.worker-library.v1"), ("mode", "application"),
                ("releaseCredit", True), ("signed", True), ("attempt", True), ("attempt", 2),
                ("run", -5), ("run", True), ("revision", "unknown"), ("extra", True),
                ("assessmentSha256", original["reviewSha256"]),
                ("commission", original["cold"]), ("cold", original["commission"]),
                ("cold", original["cold"] | {"tarSha256": r.storage.ORIGINAL_CACHE}),
                ("cold", original["cold"] | {"id": 2}),
            ]:
                with self.subTest(key=key, bad=bad):
                    data = put(original | {key: bad})
                    auth.write_bytes(data)
                    with self.assertRaises(ValueError):
                        r.authorization_record(auth, sha(data))
            for bad in (put(original) + b"\n", b'{"a":1,"a":2}'):
                auth.write_bytes(bad)
                with self.assertRaises(ValueError):
                    r.authorization_record(auth, sha(bad))

    def test_raw_authority(self):
        for role in r.NAMES:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as home:
                args, ledger = fixture(home)
                archive = args[2] / f"worker-{role}.zip"
                value = bytearray(archive.read_bytes())
                value[len(value) // 2] ^= 1
                archive.write_bytes(value)
                with isolated(ledger), self.assertRaisesRegex(ValueError, "different ZIP bytes"):
                    r.stage(*args)
                self.assertFalse((args[-1] / "share/locks/worker-restore.json").exists())

    def test_rebound_receipt_contradictions(self):
        def replace(path, changes, pin):
            def mutation(records, links):
                records[path] = put(json.loads(records[path]) | changes)
                if pin:
                    links[pin] = sha(records[path])
                    cold = json.loads(records["commission-cold.json"])
                    records["commission-cold.json"] = put(cold | {pin: links[pin]})
            return mutation

        for name, changes, key in [
            ("commission-review.json", {"status": "REFUSED"}, "reviewSha256"),
            ("commission-review.json", {"observedImages": 50}, "reviewSha256"),
            ("commission-review.json", {"unobservedImages": ["x"]}, "reviewSha256"),
            ("commission-review.json", {"commands": {}}, "reviewSha256"),
            ("commission-review.json", {"session": "other"}, "reviewSha256"),
            ("commission-review.json", {"cacheActions": {}}, "reviewSha256"),
            ("commission-review.json", {"inventory": {}}, "reviewSha256"),
            ("commission-review.json", {"receipts": []}, "reviewSha256"),
            ("worker.json", {"job": "application"}, None),
            ("assembly.json", {"releaseCredit": True}, None),
            ("controls/plan.json", {"signed": True}, None),
            ("commission-cold.json", {"restored": True}, None),
            ("commission-cold.json", {"objects": 1}, None),
            ("commission-cache.json", {"cas/ff/foreign": "00"}, None),
            ("commission-products.json", {"app": sha(b"app")}, None),
            ("commission-projection/projection.json", {"products": {}}, "projectionSha256"),
            (r.REQUESTS + FIRST + "/command.json", {"code": 1}, None),
            (r.REQUESTS + NEXT + "/command.json", {"previousSha256": sha(b"bad")}, None),
            (r.REQUESTS + NEXT + "/command.json", {"argv": ["build", "//app:hello"]}, None),
        ]:
            with self.subTest(name=name, changes=changes):
                self.refusal(replace(name, changes, key))
        for name in ("after.json", "builder/proven.sha256", r.REQUESTS + NEXT + "/dispatch.json"):
            with self.subTest(name=name):
                self.refusal(lambda files, links: files.update({name: b"replaced"}))

    def test_dispatch_contradictions(self):
        def alter(field, value):
            def mutation(records, links):
                prefix = r.REQUESTS + NEXT + "/"
                journal = json.loads(records[prefix + "dispatch.json"])
                review = json.loads(records["commission-review.json"])
                command = json.loads(records[prefix + "command.json"])
                cold = json.loads(records["commission-cold.json"])
                key, receipt = next(iter(journal["commands"].items()))
                target = receipt
                for part in field[:-1]:
                    target = target[part]
                target[field[-1]] = value
                report = review["commands"][key]
                report["receiptSha256"] = sha(encode(receipt))
                report["process"] = receipt["completion"]["process"]
                records[prefix + "dispatch.json"] = put(journal)
                journal_sha = sha(put(journal))
                command["files"]["dispatch.json"] = journal_sha
                records[prefix + "command.json"] = put(command)
                review["dispatchSha256"] = journal_sha
                review["receipts"][1][1] = sha(put(command))
                records["commission-review.json"] = put(review)
                links.update(dispatchSha256=journal_sha, commandSha256=sha(put(command)),
                             reviewSha256=sha(put(review)))
                records["commission-cold.json"] = put(cold | links)
            return mutation

        for field, value in [
            (("completion", "process", "observedImage"), False),
            (("completion", "process", "compilerSha256"), r.storage.ORIGINAL),
            (("completion", "exit"), 1), (("completion", "resultSha256"), sha(b"stale")),
            (("request", "driverSha256"), r.storage.ORIGINAL),
            (("grant", "invocation"), FIRST), (("grant", "generation"), 1),
            (("grant", "project"), "other"),
        ]:
            with self.subTest(field=field):
                self.refusal(alter(field, value))

    def test_rebound_archive_fails_before_receipt(self):
        with tempfile.TemporaryDirectory() as home:
            args, ledger = fixture(home, corrupt=True)
            with isolated(ledger), self.assertRaisesRegex(ValueError, "cache bytes disagree"):
                r.stage(*args)
            self.assertFalse((args[-1] / "share/locks/worker-restore.json").exists())

    def test_remaining_custody(self):
        with tempfile.TemporaryDirectory() as home:
            args, _ = fixture(home)
            auth, pin, inputs, work, fragment = args
            alias = Path(home) / "indirect"
            alias.symlink_to(inputs)
            for request in [(auth, pin, alias, work, fragment),
                            (auth, pin, inputs, work, work),
                            (auth, pin, inputs, work, inputs / "fragment"),
                            (auth, pin, inputs, inputs / "work", fragment)]:
                with self.subTest(case=request[2:]), self.assertRaises(ValueError):
                    r.stage(*request)
            (inputs / "extra").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                r.stage(*args)

    def test_tar_contradictions(self):
        normal = ("iteration/evidence/ordinary", b"x")
        inventory = f"{sha(normal[1])}  {normal[0]}\n".encode()
        trailer = ("iteration.sha256", inventory)
        for entries in [[normal], [trailer, normal], [normal, normal, trailer],
                        [("../outside", b"x"), trailer], [("iteration/evidence/link", None), trailer],
                        [(normal[0], b"y"), trailer]]:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as home:
                with self.assertRaises(ValueError):
                    r.audit_members(io.BytesIO(package(entries)), Path(home), sha(inventory))

    def test_malformed_nested_members(self):
        with tempfile.TemporaryDirectory() as home:
            body = compress(b"synthetic data")
            for i, name in enumerate(("wrong.zst", "../iteration.tar.zst", "/iteration.tar.zst", "iteration.tar.zst")):
                path = Path(home) / str(i)
                digest = zipped(path, name, body)
                pin = {"zipSha256": digest, "tarSha256": sha(b"changed")}
                with self.subTest(name=name), self.assertRaises(ValueError):
                    with r.archive_stream(path, "commission", pin):
                        self.fail("read invalid compressed input")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require assertions")
    unittest.main()
