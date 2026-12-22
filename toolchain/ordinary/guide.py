"""Follow the public start.md to the letter, the way a coding agent does.

guide.py SITE OUT. Every shell block of the page runs in a shell of its own, in
the order of the page. Then come the commands that its text names, up to a full
build of a second project. A draft of the site serves its own page and trust
kit. Answers over HTTP are observations. This grants no release credit.
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

HOME = "https://provenapi.org"
site, out = sys.argv[1], Path(sys.argv[2]) / "guide"
work = Path.home() / "proven-work"
steps = []


def shell(name, command, expected=(), limit=3600):
    """Run one command of the page and note its exit, time and missing output."""
    began = time.monotonic()
    log = out / f"{name}.txt"
    with log.open("wb") as sink:
        # A file and not a pipe, because `proven dev` outlives its shell.
        code = subprocess.run(
            ["bash", "-c", command],
            stdin=subprocess.DEVNULL,
            stdout=sink,
            stderr=sink,
            timeout=limit,
            check=False,
        ).returncode
    text = log.read_text(errors="replace")
    missing = [part for part in expected if part not in text]
    note(
        name,
        code == 0 and not missing,
        exit=code,
        missing=missing,
        seconds=round(time.monotonic() - began, 2),
    )
    return text


def note(name, ok, **facts):
    steps.append({"step": name, "ok": ok, **facts})
    print(json.dumps(steps[-1]), flush=True)


def events():
    lines = (work / "dev.jsonl").read_text().splitlines()
    return [json.loads(line)["result"] for line in lines if line.startswith("{")]


def tools(app):
    """Ask the MCP server of one project for its tools and for its description."""
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    calls = [
        ("tools/list", {}),
        ("tools/call", {"name": "proven_describe", "arguments": {}}),
    ]
    began, replies = time.monotonic(), {}
    with (out / "mcp.txt").open("wb") as errors:
        server = subprocess.Popen(
            ["bash", "-c", f'{path}\nexec proven mcp --app "{app}"'],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
        )
        killer = threading.Timer(120, server.kill)
        killer.start()
        for number, (method, extra) in enumerate(calls, 1):
            params = {"_meta": meta, **extra}
            line = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
            server.stdin.write(json.dumps(line).encode() + b"\n")
            server.stdin.flush()
            replies[method] = json.loads(server.stdout.readline() or b"{}").get(
                "result", {}
            )
        server.stdin.close()
        code = server.wait()
        killer.cancel()
    names = [tool["name"] for tool in replies["tools/list"].get("tools", [])]
    told = replies["tools/call"].get("structuredContent", {})
    note(
        "mcp",
        "proven_describe" in names and told.get("projectId") == "hello",
        exit=code,
        tools=names,
        project=told.get("projectId"),
        seconds=round(time.monotonic() - began, 2),
    )


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


out.mkdir(parents=True)
with urllib.request.urlopen(f"{site}/start.md", timeout=60) as reply:
    page = reply.read().decode()
(out / "start.md").write_text(page)
note("page", not re.search(r"@[A-Z][A-Z0-9_]+@", page), bytes=len(page))
page = page.replace(f"{HOME}/trust/", f"{site}/trust/")
preflight, kit, install, hello = re.findall(
    r"^```sh\n(.*?)^```$", page, re.MULTILINE | re.DOTALL
)
stop = re.search(r"To stop `proven dev`, run `([^`]+)`", page)[1]
path = next(line for line in hello.splitlines() if line.startswith("export PATH="))

text = shell(
    "preflight",
    preflight,
    ["kill ok", "gh ok", "UTF-8", "port 8080 free", "(supported, searched)"],
)
note("nothing-missing", "missing:" not in text)
shell("kit", kit, ["proven-trust-r", ": OK"])
shell("install", install, ["proven"])
if all(step["ok"] for step in steps):
    shell("hello", hello, ['{"message":"Hello, world!"}', "200 OK", '"openapi"'], 900)
    pid, began = int((work / "dev.pid").read_text()), time.monotonic()
    while (
        time.monotonic() - began < 1500
        and alive(pid)
        and not {"STARTING", "RELOADED"} & set(events())
    ):
        time.sleep(1)
    note(
        "proved-program",
        "STARTING" in events(),
        events=events(),
        seconds=round(time.monotonic() - began, 2),
    )
    shell(
        "answer",
        "curl --noproxy '*' -fsS http://127.0.0.1:8080/hello",
        ['{"message":"Hello, world!"}'],
        60,
    )
    began = time.monotonic()
    shell("stop", stop, limit=60)
    while time.monotonic() - began < 60 and alive(pid):
        time.sleep(0.05)
    note("stopped", not alive(pid), seconds=round(time.monotonic() - began, 2))
    # The page says that the download can go once the SDK is installed.
    shell("tidy", "rm -r ~/proven-setup/download-sdk-v*")
    shell(
        "build",
        f'{path}\ncd "{work}" && proven new second && cd second && proven build --json',
        ['"result":"PROVED"', '"exit":0', '"elf":"out/'],
    )
    tools(work / "second")
failures = [step["step"] for step in steps if not step["ok"]]
(out.parent / "result.json").write_text(
    json.dumps({"steps": steps, "failures": failures, "user": os.getuid()}, indent=1)
)
print("Failures", failures)
sys.exit(bool(failures))
