"""Read and join a controller-approved native publication. Never imports the product."""

import hashlib
import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksum(value):
    require(
        type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid SHA-256"
    )
    return value


def token(value):
    require(
        type(value) is str and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,159}", value),
        "unsafe identifier",
    )
    return value


def exact(value, names):
    require(
        type(value) is dict and value.keys() == set(names.split()),
        "unexpected record keys",
    )
    return value


def encode(value):
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode()


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON member")
        return obj

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    encode(obj)  # Reject nonfinite or invalid Unicode values.
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def direct(path, directory=False):
    st = path.lstat()
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and (
            stat.S_ISDIR(st.st_mode)
            if directory
            else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        ),
        "indirect or special file",
    )
    return path


def sha(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path, pin=None):
    raw = direct(path).read_bytes()
    if pin is not None:
        require(digest(raw) == checksum(pin), f"changed {path.name}")
    return decode(raw)


def write(path, value):
    with path.open("xb") as stream:
        stream.write(encode(value) + b"\n")


def tree(root, project=False):
    result = {}

    def visit(folder):
        for path in sorted(direct(folder, True).iterdir()):
            if path.is_dir():
                if project and path == root / "out":
                    direct(path, True)
                else:
                    visit(path)
            else:
                result[path.relative_to(root).as_posix()] = sha(path)

    visit(root)
    return result


def sub(files, prefix):
    return {k[len(prefix) :]: v for k, v in files.items() if k.startswith(prefix)}


@dataclass
class Run:
    root: Path
    elf: Path
    source: dict
    generated: dict
    report: dict
    binding: dict

    @property
    def scope(self):
        return self.binding["scope"]


def strict(root, report, record_pin, project_id, elf_pin):
    """The outside operator first authenticates the checker, evidence and full proof."""
    receipt = report["checks"]["checkerReceipt"]
    require(
        re.fullmatch(r"acceptance/[1-9][0-9]{0,19}/receipt\.json", receipt),
        "wrong receipt path",
    )
    path = root / receipt
    row, folder = read(path), path.parent
    challenge = row["challenge"]
    nonce, number = challenge["nonce"], challenge["request"]
    final = read(folder / "final.json", record_pin)
    require(
        row["stage"] == "strict"
        and row["record"] == record_pin
        and all(type(k) is int and 0 < k < 2**64 for k in (nonce, number))
        and nonce != number
        and str(number) == folder.name
        and final["status"] == "consumed"
        and final["failure"] is None
        and encode(final["challenge"]) == encode(challenge)
        and final["files"]
        == {
            k: sha(folder / k)
            for k in [
                "invocation.json",
                "identities.json",
                "process.json",
                "session.json",
                "stdin",
                "stderr",
                "stdout",
            ]
        }
        and row["invocation"] == final["files"]["invocation.json"],
        "wrong or incomplete consumed strict transcript",
    )
    process, session = read(folder / "process.json"), read(folder / "session.json")
    require(
        session["stage"] == "strict"
        and encode(session["challenge"]) == encode(challenge)
        and session["checker"]["binding"] == row["checker"]
        and row["checker"]
        == report["inputs"]["files"]["authority/checker/binding.json"]
        and type(process["exit"]) is int
        and process["exit"] == 0
        and process["failure"] is None
        and process["signal"] is None
        and process["sent"] == (folder / "stdin").stat().st_size
        and (folder / "stdout").read_bytes() == f"1 4 {nonce} {number} 0\n".encode()
        and (folder / "stderr").read_bytes() == b"",
        "wrong checker, stage or result",
    )
    record = read(folder / "invocation.json")
    observed = record["observed"]["report"]
    actual = read(root / "strict" / f"{number}.json")
    expected = {
        "receipt": receipt,
        "links": record["trusted"]["links"],
        "observations": observed,
    }
    live = observed["live"]
    scope = {
        "project": project_id,
        "profile": report["run"]["profile"],
        "run": root.name,
        "revision": report["run"]["commit"],
        "inputs": report["inputs"]["sha256"],
    }
    require(
        encode(actual) == encode(expected)
        and live["scope"] == observed["finalScope"] == scope
        and observed["tested"] == elf_pin
        and live["seal"] == record["trusted"]["proof"]["seal"]
        and all(
            live["seal"][k] == elf_pin
            for k in ("elf", "verdictBytes", "publishedBytes")
        ),
        "different approved strict scope or ELF",
    )
    return live


def publication(root, pins, sdk_pin, profile, project_id):
    """Check all immutable input files used by the independent HTTP observer."""
    direct(root, True)
    elf_pin = checksum(pins["elfSha256"])
    report = read(root / "report.json", checksum(pins["reportSha256"]))
    run, build, claims = report["run"], report["build"], report["properties"]
    require(
        root.name == run["runId"] == pins["runId"]
        and run["profile"] == profile
        and run["scope"] == "STANDALONE"
        and run["transport"] == "native"
        and run["status"] == "PASS"
        and run["toolchain"]["digests"]["Installed SDK"] == sdk_pin
        and report["diagnostics"] == []
        and build["typeStatus"] == build["safetyStatus"] == "PROVED"
        and build["verdictSha256"]
        == build["publishedSha256"]
        == build["executedSha256"]
        == elf_pin
        and claims
        and any(c["required"] is True for c in claims)
        and all(
            c["proofStatus"] == "PROVED" and c["testStatus"] == "PASS"
            for c in claims
            if c["required"]
        )
        and report["checks"]["tests"]
        and all(t["status"] == "PASS" for t in report["checks"]["tests"]),
        "missing positive native strict run",
    )
    inputs = report["inputs"]
    files = inputs["files"]
    require(
        encode(read(root / "inputs.json")) == encode(inputs)
        and inputs["after"] == files
        and inputs["sha256"] == inputs["afterSha256"] == digest(encode(files))
        and files["toolchain/sdk.lock.json"] == sdk_pin,
        "different input map, installed SDK or pre/post digest",
    )
    source, generated = sub(files, "project/"), sub(files, "generated/")
    require(
        {"api.toml", "policy/bindings.json"} <= source.keys()
        and tree(root / "source") == source
        and tree(root / "generated") == generated
        and {"bindings.json", "sources.json", "ir.json", "instance.json"}
        <= generated.keys()
        and generated["openapi.json"]
        == generated["app/src/openapi.json"]
        == pins["openapiSha256"]
        and all(sha(root / p) == pin for p, pin in generated.items() if "/" not in p),
        "changed project, generation or OpenAPI",
    )
    published = read(root / "bin/publication.json")
    name = token(published["name"])
    elf = root / "bin" / name
    require(
        published["executable"] == "bin/" + name
        and published["identity"] == sha(elf) == elf_pin
        and run["target"] == "//app:" + name
        and published["inputSha256"] == inputs["sha256"]
        and published["status"] == "PROVED",
        "different published application",
    )
    live = strict(
        root, report, checksum(pins["strictRecordSha256"]), project_id, elf_pin
    )
    return Run(root, elf, source, generated, report, live)
