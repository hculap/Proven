"""Generalize only proven_session in the pinned, claims-enabled v2 source copy.

The private build applies ticket/project.py then claims/project.py --ticket-v2
and verifies their exact manifests first. The ordinary compiler, all proofs
and ticket frames in the v2 projection remain byte-for-byte unchanged.
"""

import os
import stat
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).absolute().parent
TICKET = HERE.parent / "ticket"
MAIN = "compiler/cli/rattle/src/main.rt"
BEFORE = "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f"
AFTER = "50f1d3f8170c68a6d2e3ffa57e85d99d72cf918eaee80e4857ce116872470c97"
OLD_SESSION = "369bf4a4d9b0485643b7961557accf4127e26ff09cfff8ec3bbdb4707724297d"
NEW_SESSION = "503ce2a1ab65c8ab518f010607be8563f9fb584db4cd52802abbcaede6cdbb60"
LIMIT = 65536


def direct(path):
    meta = path.lstat()
    if not (
        stat.S_ISREG(meta.st_mode)
        and meta.st_nlink == 1
        and meta.st_size <= LIMIT
        and path.resolve(strict=True) == path
    ):
        raise ValueError(f"indirect or oversized {path.name}")
    return meta


def verified(path, pin):
    meta = direct(path)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
        if not os.path.samestat(meta, os.fstat(stream.fileno())):
            raise ValueError("file changed while reading")
    if len(data) != meta.st_size or sha256(data).hexdigest() != pin:
        raise ValueError(f"different {path.name}")
    return data


def inventory(root, manifest):
    # The complete manifest, including every relative path, is pinned first.
    sources = {}
    for line in manifest.decode("ascii").splitlines():
        pin, path = line.split(" ")
        sources[path] = verified(root / path, pin)
    return sources


def project():
    root = Path.cwd()
    copy = root.parent
    if (
        root.name != "rattle"
        or copy.name != "copy"
        or direct(copy / ".disposable-observer").st_size
        or any(os.path.lexists(site / ".git") for site in (root, copy))
    ):
        raise ValueError("private compiler copy required")

    before = verified(TICKET / "projected.sha256", BEFORE)
    after = verified(HERE / "projected.sha256", AFTER)
    sources = inventory(root, before)
    old = verified(TICKET / "session.rt", OLD_SESSION).replace(
        b"proven_step(words);", b"proven_step(words, ticket);"
    )
    new = verified(HERE / "session.rt", NEW_SESSION)
    if sources[MAIN].count(old) != 1:
        raise ValueError("different v2 session boundary")
    sources[MAIN] = sources[MAIN].replace(old, new)
    result = b"".join(
        f"{sha256(data).hexdigest()} {name}\n".encode() for name, data in sources.items()
    )
    if result != after:
        raise ValueError("unexpected projected sources")

    # Replace the one CLI file atomically within the exclusive disposable copy.
    main = root / MAIN
    with tempfile.TemporaryDirectory(dir=copy) as temp:
        path = Path(temp) / "main.rt"
        path.write_bytes(sources[MAIN])
        path.chmod(direct(main).st_mode & 0o777)
        os.replace(path, main)
    inventory(root, after)
    return result


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("unexpected projection argument")
    sys.stdout.buffer.write(project())
