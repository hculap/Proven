"""Trace SI01's no-field boundary on the original R6 Hello publication."""

import argparse
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(REPO / "tests/sdk"), str(REPO / "tests")]
import probes
from wire.corpus import Case, request
from wire.response import check_response, require

# Measured samples-1 and signed SDK R6 p-b79f9328a9fc9957a2a46a12af253089
# have the same verdict payload, published executable and OpenAPI bytes.
MEASUREMENT = "2d9aec20ee608b27fae9410c58eecc6b14707d4fd12d4717c68f407d21cfcef9"
ELF = "14c3210c6dbd8f1afecc5ba06cad17378b1a7fac2257c090daa9f86712b4cb3e"
SCHEMA = "7b298aec510ddf2c5e6b9bdcc012ba9bfb306c1d21829f99cc6e9a8e5cd14441"
OAS = REPO / "toolchain/cli/inputs/references/hello.json"
HELLO = {"message": "Hello, world!"}


def corpus():
    """Owner intent, reviewed SI01 examples, PRD §05.2. No app imports."""
    require(probes.sha(OAS) == SCHEMA, "different schema reference")
    yield Case("literal", request("GET", "/hello"), "hello", 200, HELLO)
    yield Case("empty-query", request("GET", "/hello?"), "hello", 200, HELLO)
    for name, query in (("unexpected", "unexpected=1"), ("repeated", "x=1&x=2")):
        yield Case(
            name,
            request("GET", "/hello?" + query),
            "hello",
            422,
            {"error": "invalid_input"},
        )
    yield Case(
        "extra-path",
        request("GET", "/hello/tail"),
        None,
        404,
        {"error": "route_not_found"},
    )
    for method in ("HEAD", "POST"):
        wire = request(method, "/hello", b"Content-Length: 0")
        yield Case(
            "wrong-" + method,
            wire,
            None,
            405,
            {"error": "method_not_allowed"},
            allow="GET",
        )
    yield Case(
        "published", request("GET", "/openapi.json"), None, 200, OAS.read_bytes()
    )
    yield Case("after", request("GET", "/hello"), "hello", 200, HELLO)


def save(path, record):
    with path.open("x", encoding="utf-8") as file:
        json.dump(record, file, sort_keys=True, indent=2)
        file.write("\n")


def exchange(folder, vector, port):
    require(port == 8080, "unexpected port")
    (folder / (vector.name + ".request")).write_bytes(vector.wire)
    deadline = time.monotonic() + 6
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(vector.wire)
        data = bytearray()
        while True:
            client.settimeout(max(0.001, deadline - time.monotonic()))
            part = client.recv(16384)
            if not part:
                break
            data += part
            require(
                len(data) <= 1 << 20 and time.monotonic() < deadline, "response limit"
            )
    (folder / (vector.name + ".response")).write_bytes(data)
    check_response(vector, bytes(data))


def observe(out):
    require(probes.sha(out / "origin.json") == MEASUREMENT, "wrong measurement")
    source = out.parent / "acquired/review/evidence/samples/hello/link/products"
    binary = source / "hello"
    require(
        all(probes.sha(source / k) == ELF for k in ("hello", "hello.verdict")),
        "unbound input",
    )
    binary.chmod(0o500)
    require(probes.native(binary) == ELF, "wrong native image")
    save(out / "host.json", probes.host())
    stdout = out / "stdout"
    with (
        stdout.open("xb") as log,
        (out / "stderr").open("xb") as errors,
        subprocess.Popen(
            [str(binary)],
            cwd=out,
            stdin=subprocess.DEVNULL,
            env={},
            stdout=log,
            stderr=errors,
            start_new_session=True,
        ) as process,
    ):
        try:
            live = probes.await_listener(
                process, stdout, time.monotonic() + 8, standalone=True
            )
            require(
                live["path"] == str(binary) and live["sha256"] == ELF,
                "wrong listener",
            )
            save(out / "listener.json", live)
            for case in corpus():
                exchange(out, case, live["port"])
            require(process.poll() is None, "lost listener")
            require(
                probes.native(Path(f"/proc/{process.pid}/exe")) == ELF,
                "image changed",
            )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    probes.listeners(fresh=True)
    require(process.returncode == -15, "unexpected shutdown")
    save(
        out / "stopped.json",
        {"pid": process.pid, "exit": process.returncode, "sha256": ELF},
    )


def audit(out):
    require(probes.sha(out / "origin.json") == MEASUREMENT, "unrelated program")
    live = probes.parse((out / "listener.json").read_bytes())
    require(
        live["port"] == 8080 and live["sha256"] == ELF and live["tracerPid"] == 0,
        "invalid binding",
    )
    require(
        probes.parse((out / "stopped.json").read_bytes())
        == {
            "pid": live["pid"],
            "exit": -15,
            "sha256": ELF,
        },
        "wrong process",
    )
    host = probes.parse((out / "host.json").read_bytes())
    require(
        host["machine"][4] == "x86_64"
        and host["tracerPid"] == 0
        and [name for _, name in host["interfaces"]] == ["lo"],
        "wrong host or network",
    )
    expected = {}
    files = set()
    for case in corpus():
        req, resp = case.name + ".request", case.name + ".response"
        files.update((req, resp))
        require((out / req).read_bytes() == case.wire, "different request")
        check_response(case, (out / resp).read_bytes())
        expected[case.name] = {
            "status": case.status,
            "request": probes.sha(out / req),
            "response": probes.sha(out / resp),
        }
    require({p.name for p in out.glob("*.re*")} == files, "extra exchange")
    return {"scope": "SI01_HELLO_HTTP_ONLY", "sha256": ELF, "exchanges": expected}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=["observe", "audit"])
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    base = args.folder.absolute()
    path = base / "observations.json"
    if args.phase == "observe":
        observe(base)
        save(path, audit(base))
    result = audit(base)
    require(probes.parse(path.read_bytes()) == result, "observation drift")
    print("MATCH", result["scope"], len(result["exchanges"]), probes.sha(path))


if __name__ == "__main__":
    main()
