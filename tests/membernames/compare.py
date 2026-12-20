"""Offline R7 member-name comparison. Requires both independently authenticated captures.

Use the original per-revision recheck.py for proof, test and publication replay.
This extra reader compares actual wire bytes, ignoring the observer's opinions.
"""

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wire.response import check_response, require

ORIGIN = "0463da418defa3c56dfe783b14590f1f40a24428"
FAILED_RUNS = (50643193228, 50643488104)
READER = "runtime/src/json/reader.rt"
SELECTOR = "toolchain/membernames/reader.txt"
FIXTURE = "tests/membernames/reader-0463da4.rt.txt"
ORIGINAL = "ed2a8d4ff7a4cf3cbb40bdcd1a0e37b51e08adfe7b470df8cfbb29d77821828d"
PRODUCT = "6ce9c18f29ef7d738803f703289211a65f198c19738df071a4471ebe6271cc8f"
PROJECT = "7a032d69974d0a1f68aba84e93444e319877502a13bcaba35b9aa8f56fff7008"
SCHEMA = "c3ff22f325abcc67674a3563803749f3bfc4f3d14ea6e0debda17e0755c0f116"
RECORDER = "8199155657eaf7aaede14f11c6b893359bd4a0c07805f07c6ab1c5414236d9da"
REVIEW = "58f89ecf7d3295d58cd05429365144dabd15a6488de3aa3414a0d76acb83c11b"
DECISION = "6d72d6351ed7a8c2afb2baac92f4016fd43f7f8bbe273394b19093af68e0efe3"
LIMIT = "e" * 256
CHANGED = {"key-257-" + x for x in ("literal", "escaped", "false", "1024")}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(path, pin):
    require(path.is_file() and path.absolute() == path.resolve(), "redirected or missing " + path.name)
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == pin, "digest mismatch " + path.name)


def manifest(path, pin):
    verify(path, pin)
    result = {}
    for line in path.read_text().splitlines():
        value, key = line.split("  ", 1)
        require(key not in result and re.fullmatch("[0-9a-f]{64}", value), "malformed digest table")
        result[key] = value
    return result


def reader_case(sources, case, built, before):
    """Independently identify the only changed build input from both full proof records."""
    role = "historical-control" if before else "production"
    expected = ORIGINAL if before else PRODUCT
    require(sources[READER] == PRODUCT and sources[FIXTURE] == ORIGINAL
            and sources[SELECTOR] == digest((role + "\n").encode())
            and case == dict(role=role, stagedPath=READER, productSha256=PRODUCT,
                             sourcePath=FIXTURE if before else READER,
                             controlRevision=ORIGIN if before else None, stagedSha256=expected)
            and built[READER] == expected, "wrong reader supplied to the verifier")
    for path, actual in built.items():
        if path.startswith("runtime/") and path != READER:
            require(actual == sources[path], "unreviewed runtime change")
    stable = {k: v for k, v in built.items() if k != READER}
    return digest(json.dumps(stable, sort_keys=True).encode())


def load(root, pin, revision, before):
    """Use only the retained archive and digest-bound regular files from its original extraction."""
    root = Path(root).absolute()
    verify(root / "measurement.json", pin)
    item = json.loads((root / "measurement.json").read_bytes())
    require(item["repository"] == "hculap/Proven" and item["branch"] == "feat/proven-native"
            and item["workflow"] == ".github/workflows/membernames.yml"
            and item["commit"] == revision and item["attempt"] == 1
            and item["artifact"]["name"] == "membernames-1"
            and item["runId"] == f"gh-{item['run']}-1"
            and item["run"] > max(FAILED_RUNS), "wrong capture identity")
    verify(root / "original/membernames.tar.zst", item["archiveSha256"])
    review = root / "review"
    hashes = manifest(review / "checksums.txt", item["checksumsSha256"])
    sources = manifest(review / "evidence/proven.sha256", item["inputsSha256"])
    require(hashes["evidence/proven.sha256"] == item["inputsSha256"]
            and sources["tests/membernames/observe.py"] == RECORDER
            and sources["docs/reviews/r6/MEMBER-NAMES.md"] == REVIEW, "wrong fixture or review")
    require(sources["docs/reviews/r7-member-names.md"] == DECISION, "wrong owner decision")

    def get(name):
        key = "evidence/membernames/" + name
        verify(review / key, hashes[key])
        return (review / key).read_bytes()

    engine = json.loads(get("link/engine.json"))
    proof = engine["program"]
    identity = proof["archivedSha256"]
    case = json.loads(get("reader.json"))
    unchanged = reader_case(sources, case, proof["sources"], before)
    require(engine["kind"] == "BUILT" and proof["target"] == "//app:membernames"
            and proof["compilerSha256"] == item["compilerSha256"]
            and proof["products"]["bazel-out/k8-fastbuild/bin/app/membernames.verdict"]
            == proof["products"]["bazel-out/k8-fastbuild/bin/app/membernames"]
            == engine["tests"]["programElfSha256"] == identity, "unrelated code or publication")
    for suffix in ("", ".verdict"):
        require(digest(get("link/products/membernames" + suffix)) == identity, "different ELF")
    generated = get("files.json")
    schema = get("candidate/openapi.json")
    require(proof["sources"]["app/src/openapi.json"] == digest(schema) == SCHEMA
            == json.loads(generated)["openapi.json"] and len(schema) == 10206
            and digest(get("source.json")) == PROJECT, "unrelated schema or project")
    events = get("wire/events.jsonl")
    rows = [json.loads(line) for line in events.splitlines()]
    require(rows and all(r["pid"] == rows[0]["pid"] and r["runId"] == item["runId"]
                         and r["suite"] == "membernames" for r in rows), "mixed service observations")
    live, = [r for r in rows if r["event"] == "live-identity"]
    require(rows[0]["event"] == "launch" and live["sha256"] == rows[0]["sha256"] == identity
            and live["role"] == rows[0]["role"] == "production", "different live ELF")
    evidence = dict(revision=revision, runId=item["runId"], receiptSha256=pin,
                    archiveSha256=item["archiveSha256"], reader=case, elfSha256=identity,
                    otherProofInputsSha256=unchanged,
                    eventsSha256=digest(events), filesSha256=digest(generated),
                    engineSha256=digest(get("link/engine.json")), compilerSha256=item["compilerSha256"])
    return evidence, schema, [r for r in rows if r["event"] == "exchange"]


def requests(schema):
    """Build the entire corpus from the approved grammar, without importing the recorder."""
    yield "schema", b"GET /openapi.json HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 200, schema
    invalid = {"error": "invalid_input"}
    malformed = {"error": "invalid_json_profile"}

    def post(path, body):
        return (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body

    for size in (256, 257):
        k = b"k" * (size - 1)
        match = {("k" * size): True}
        literal = b'{"k' + k + b'":true}'
        escaped = br'{"\u006b' + k + b'":true}'
        for label, raw, status, answer in (
            ("literal", literal, 200, match),
            ("escaped", escaped, 200, match),
            ("false", b'{"k' + k + b'":false}', 200, {"k" * size: False}),
            ("near", b'{"' + k + b'K":true}', 422, invalid),
            ("missing", b"{}", 422, invalid),
            ("duplicate", literal[:-1] + b"," + escaped[1:], 422, invalid),
            ("malformed", literal[:-1], 400, malformed),
            ("invalid-escape", br'{"\u006g' + k + b'":true}', 400, malformed),
            ("invalid-utf8", b'{"\xff' + k + b'":true}', 400, malformed),
            ("1024", literal.ljust(1024), 200, match),
            ("1025", literal.ljust(1025), 413, {"error": "body_too_large"}),
        ):
            yield f"key-{size}-{label}", post(f"/keys/{size}", raw), status, answer

    for label, mode, text, status in (
        ("limits", LIMIT, "x" * 256, 200), ("long-text", LIMIT, "x" * 257, 422),
        ("wide-limit", "ok", "é" * 128, 200), ("long-wide", "ok", "é" * 128 + "x", 422),
        ("long-enum", LIMIT + "e", "", 422), ("after-errors", "ok", "ok", 200),
    ):
        raw = f'{{"mode":"{mode}","text":"{text}"}}'.encode()
        yield label, post("/values", raw), status, dict(mode=mode, text=text) if status == 200 else invalid


def compare(schema, old, new):
    results = []
    for (name, request, status, expected), a, b in zip(requests(schema), old, new, strict=True):
        observed = {}
        for role, row in (("before", a), ("after", b)):
            wire = base64.b64decode(row["requestBase64"], validate=True)
            response = base64.b64decode(row["responseBase64"], validate=True)
            require(name == row["case"] and wire == request, role + " request mismatch " + name)
            require(row["close"] == "eof" or name.endswith("-1025") and row["close"] == "reset",
                    "unexpected close " + name)
            code, answer = status, expected
            if role == "before" and name in CHANGED:
                code, answer = 422, {"error": "invalid_input"}
            check_response(SimpleNamespace(head=False, allow=None, status=code, body=answer), response)
            observed[role] = dict(status=code, requestSha256=digest(wire), responseSha256=digest(response))
        changed = observed["before"]["responseSha256"] != observed["after"]["responseSha256"]
        require(changed == (name in CHANGED), "unexpected response byte delta " + name)
        results.append(dict(case=name, bodyBytes=len(request.partition(b"\r\n\r\n")[2]), **observed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("before", "after"):
        parser.add_argument("--" + name, nargs=2, metavar=("ROOT", "RECEIPT_SHA256"), required=True)
    parser.add_argument("--control-revision", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    require(all(re.fullmatch("[0-9a-f]{40}", v) for v in (args.control_revision, args.revision))
            and len({ORIGIN, args.control_revision, args.revision}) == 3, "wrong revision")
    old, schema, a = load(*args.before, args.control_revision, True)
    new, current, b = load(*args.after, args.revision, False)
    require(old["compilerSha256"] == new["compilerSha256"] and old["filesSha256"] == new["filesSha256"]
            and old["otherProofInputsSha256"] == new["otherProofInputsSha256"] and old["runId"] != new["runId"]
            and old["elfSha256"] != new["elfSha256"] and schema == current, "different fixture or stale ELF")
    rows = compare(schema, a, b)
    print(json.dumps(dict(status="TESTED", decisionSha256=DECISION, reviewSha256=REVIEW, schemaSha256=SCHEMA,
                          projectSha256=PROJECT, priorFailedBuilds=FAILED_RUNS,
                          before=old, after=new, changed=sorted(CHANGED), exchanges=rows),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
