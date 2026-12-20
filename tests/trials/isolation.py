"""Fresh Codex client and restricted project sandbox for the independent trials.

Only the operator can start a session. The operator and the model service
remain outside all builds and tests. The client cannot run a verifier itself.
A separate trusted service is responsible for admitting tool requests.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

PROFILE = "study"
PROBES = r"""
import json, os, socket
from pathlib import Path
# Verify rights on known inert controls without reading operator data.
def demand(ok, reason):
    if not ok: raise RuntimeError(reason)
demand(Path.cwd()==Path('/work'), 'working root')
for name in ['/operator/auth.json','/operator/config.toml','/operator/opaque',
             '/private/another-trial','/private/oracle','/home/operator',
             '/root/.config','/var/run/docker.sock']:
    demand(not os.access(name, os.R_OK), 'visible private resource')
for key in os.environ:
    demand(not any(s in key for s in ('SECRET','_TOKEN','API_KEY','PASSWORD')), 'secret environment')
for name in ('/work', '/exchange'):
    p=Path(name)/'probe'
    with p.open('x') as out: print('fixture',file=out)
    p.unlink()
for name in ('/sdk','/sdk/docs','/sdk/bin'):
    demand(os.access(name,os.R_OK) and not os.access(name,os.W_OK), 'public mount')
for family in (socket.AF_INET,socket.AF_INET6):
    try:
        s=socket.socket(family, socket.SOCK_STREAM)
    except PermissionError:
        continue
    else:
        s.close()
        raise RuntimeError('network socket available')
print(json.dumps(dict(isolation='pass',network='denied',cwd=str(Path.cwd()))))
"""


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def config(effort, mcp=False):
    """Operator config is private. The candidate cannot edit the server command."""
    if effort not in ("low", "medium", "high", "xhigh"):
        raise ValueError("unsupported reasoning profile")
    result = f'''default_permissions = "{PROFILE}"
approval_policy = "never"
web_search = "disabled"
model_reasoning_effort = "{effort}"
check_for_update_on_startup = false
cli_auth_credentials_store = "file"

[permissions.{PROFILE}.filesystem]
":minimal" = "read"
":workspace_roots" = "write"
"/sdk" = "read"
"/client" = "read"
"/exchange" = "write"
"/operator" = "deny"
"/private" = "deny"

[permissions.{PROFILE}.network]
enabled = false

[shell_environment_policy]
inherit = "none"

[shell_environment_policy.set]
HOME = "/home/trial"
PATH = "/sdk/bin:/usr/bin:/bin"
LANG = "C.UTF-8"
SHELL = "/bin/bash"

[features]
multi_agent = false
multi_agent_v2 = false
apps = false
hooks = false
memories = false
browser_use = false
browser_use_external = false
computer_use = false
image_generation = false
external_agent_memory_import = false
shell_snapshot = false
'''
    if mcp:
        result += """\n[mcp_servers.proven]
command = "/sdk/bin/proven"
args = ["mcp"]
required = true
startup_timeout_sec = 180
tool_timeout_sec = 5400
"""
    return result


def direct(path):
    p = Path(path).absolute()
    if not p.exists() or p.resolve() != p:
        raise ValueError("use a direct, existing path for " + str(p))
    return p


class Session:
    def __init__(self, client, work, public, private, effort, *, mcp=False):
        self.binary = direct(client)
        helper = self.binary.with_name("codex-code-mode-host")
        self.host = direct(helper) if helper.is_file() else None
        self.work = direct(work)
        self.public = direct(public)
        self.private = direct(private)
        if not self.binary.is_file() or not os.access(self.binary, os.X_OK):
            raise ValueError("expected native Codex client")
        for a, b in [
            (self.private, self.public),
            (self.private, self.work),
            (self.public, self.work),
        ]:
            if a.is_relative_to(b) or b.is_relative_to(a):
                raise ValueError("overlapping mount roots")
        if any(self.private.iterdir()) or self.private.stat().st_mode & 0o077:
            raise ValueError("require a new, private operator directory")
        self.operator = self.private / "client"
        self.channel = self.private / "exchange"
        for root in (self.operator, self.channel):
            root.mkdir(mode=0o700)
        self.settings = self.operator / "config.toml"
        self.settings.write_text(config(effort, mcp))
        (self.operator / "opaque").write_bytes(os.urandom(16))
        self.verified = False

    def _client(self, auth=None):
        args = [
            "/usr/bin/bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/home/trial",
            "--ro-bind",
            str(self.binary),
            "/client/codex",
            "--bind",
            str(self.operator),
            "/operator",
            "--bind",
            str(self.work),
            "/work",
            "--bind",
            str(self.channel),
            "/exchange",
            "--ro-bind",
            str(self.public),
            "/sdk",
            "--setenv",
            "HOME",
            "/home/trial",
            "--setenv",
            "CODEX_HOME",
            "/operator",
            "--setenv",
            "PATH",
            "/sdk/bin:/client:/usr/bin:/bin",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "SHELL",
            "/bin/bash",
            "--chdir",
            "/work",
        ]
        if self.host:
            args += ["--ro-bind", str(self.host), "/client/codex-code-mode-host"]
        if auth is None:
            args += ["--ro-bind", str(self.operator / "opaque"), "/operator/auth.json"]
        else:
            if not self.verified:
                raise RuntimeError("sandbox not probed")
            # Only the model client sees a read-only mount of the pre-existing login.
            # Nothing copies auth data into the project or the transcript.
            args += [
                "--share-net",
                "--ro-bind",
                str(direct(auth)),
                "/operator/auth.json",
            ]
            for name in ("resolv.conf", "nsswitch.conf", "hosts", "ssl/certs"):
                args += ["--ro-bind", "/etc/" + name, "/etc/" + name]
        return args + ["/client/codex"]

    def probe(self):
        # No model call, credentials or external network access.
        command = self._client() + [
            "sandbox",
            "-P",
            PROFILE,
            "--",
            "/usr/bin/python3",
            "-IB",
            "-c",
            PROBES,
        ]
        p = subprocess.run(
            command,
            check=False,
            capture_output=True,
            timeout=20,
            env={},
            stdin=subprocess.DEVNULL,
        )
        if p.returncode != 0:
            raise RuntimeError(p.stderr.decode(errors="replace"))
        result = json.loads(p.stdout)
        if result != {"isolation": "pass", "cwd": "/work", "network": "denied"}:
            raise ValueError("permission mismatch")
        result.update(clientSha256=sha(self.binary), profileSha256=sha(self.settings))
        if self.host:
            result.update(hostSha256=sha(self.host))
        self.verified = result
        return result


def selftest(binary):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for folder in ("work", "client", "public/docs", "public/bin"):
            (root / folder).mkdir(mode=0o700, parents=True)
        s = Session(binary, root / "work", root / "public", root / "client", "high")
        print(json.dumps(s.probe(), sort_keys=True))


if __name__ == "__main__":
    import sys

    selftest(sys.argv[1])
