"""Measure every SDK member without importing or executing an SDK file."""

import hashlib
import json
import os
import re
import shutil
import stat

CLI = "bin/proven"
LOCK = "sdk.lock.json"
TARGET = "x86_64-linux-v3"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return json.dumps(
        value, separators=(",", ":"), ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checksum(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "bad pin")
    return value


def decode(raw):
    def unique(items):
        require(len(items) == len(dict(items)), "duplicate JSON key")
        return dict(items)

    def invalid(_):
        raise ValueError("nonfinite JSON value")

    result = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    require(type(result) is dict, "expected JSON record")
    return result


def direct(path):
    require(
        path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(),
        "indirect directory",
    )
    return path


def pinned(path, pin):
    direct(path.parent)
    meta = path.lstat()
    require(
        stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_size <= 64 << 20,
        "indirect or oversized identity",
    )
    raw = path.read_bytes()
    require(digest(raw) == checksum(pin), "changed identity")
    return decode(raw)


def expected(plan, lock):
    """The authenticated plan supplies both non-recursive identities."""
    entries = dict(lock["entries"])
    origin = lock["origin"]
    require(
        plan["format"] == "proven.iteration.v1"
        and plan["revision"] == origin["sourceRevision"]
        and re.fullmatch("[0-9a-f]{40}", plan["revision"])
        and lock["target"] == TARGET
        and type(lock["format"]) is int
        and lock["format"] == 1
        and type(lock["entries"]) is dict
        and not {CLI, LOCK}.intersection(entries),
        "different origin or cyclic SDK identity",
    )
    for key, field in (
        ("bin/bazel", "bazelSha256"),
        ("lib/upstream/rattle/build/rattle", "compilerSha256"),
    ):
        require(
            entries[key] == {"kind": "file", "executable": True, "sha256": checksum(origin[field])},
            "different tool identity",
        )
    for key, field in ((CLI, "cliSha256"), (LOCK, "sdkLockSha256")):
        entries[key] = {
            "kind": "file",
            "executable": key == CLI,
            "sha256": checksum(plan[field]),
        }
    return entries


def confined(name, target, entries):
    """Admit only the installer's leading-parent, then direct, link grammar."""
    base = name.split("/")[:-1]
    parts = target.split("/")
    while parts and parts[0] == "..":
        require(base, "link escapes SDK")
        base.pop()
        parts.pop(0)
    require(
        parts
        and all(part not in ("", ".", "..") for part in parts)
        and "/".join(base + parts) in entries,
        "nonlocal SDK link",
    )


def inspect(root, entries, *, copy_to=None, measure_only=False):
    """Walk actual direct entries. Never construct output names from a lock.

    The initial pass measures page demand before allocating the mount. The
    writer copies data and modes only. The final pass independently hashes
    the complete sealed tree, including the installed CLI and lock.
    """
    require(not (copy_to and measure_only), "ambiguous inventory operation")
    pending = [direct(root)]
    if copy_to:
        require(not any(direct(copy_to).iterdir()), "unclean staging mount")
    missing = set(entries)
    page = os.sysconf("SC_PAGE_SIZE")
    sizes = {"files": 0, "directories": 0, "links": 0, "fileBytes": 0, "pageBytes": 0}
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(root).as_posix()
            require(name in missing, "unexpected SDK member")
            missing.remove(name)
            row = entries[name]
            meta = path.lstat()
            mode = stat.S_IMODE(meta.st_mode)
            dest = copy_to / name if copy_to else None
            if stat.S_ISDIR(meta.st_mode):
                require(row == {"kind": "directory"} and mode == 0o755, "SDK directory")
                pending.append(path)
                sizes["directories"] += 1
                if dest:
                    dest.mkdir()
                    dest.chmod(mode)
            elif stat.S_ISLNK(meta.st_mode):
                target = os.readlink(path)
                require(
                    meta.st_nlink == 1
                    and mode == 0o777
                    and row == {"kind": "link", "target": target},
                    "SDK link",
                )
                confined(name, target, entries)
                sizes["links"] += 1
                sizes["pageBytes"] += page
                if dest:
                    dest.symlink_to(target)
                elif not measure_only:
                    require(path.resolve(strict=True).is_relative_to(root), "link escape")
            else:
                require(
                    stat.S_ISREG(meta.st_mode)
                    and meta.st_nlink == 1
                    and mode in (0o444, 0o555)
                    and row["executable"] is (mode == 0o555)
                    and row
                    == {
                        "kind": "file",
                        "executable": mode == 0o555,
                        "sha256": checksum(row["sha256"]),
                    },
                    "SDK file type or mode",
                )
                sizes["files"] += 1
                sizes["fileBytes"] += meta.st_size
                sizes["pageBytes"] += (meta.st_size + page - 1) // page * page
                if measure_only:
                    continue
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(path, flags), "rb") as src:
                    require(os.path.samestat(meta, os.fstat(src.fileno())), "changed SDK file")
                    if dest:
                        with dest.open("xb") as out:
                            shutil.copyfileobj(src, out, length=1 << 20)
                            os.fchmod(out.fileno(), mode)
                        os.utime(dest, ns=(meta.st_atime_ns, meta.st_mtime_ns))
                    else:
                        require(
                            hashlib.file_digest(src, "sha256").hexdigest() == row["sha256"],
                            "different sealed SDK bytes",
                        )
    require(not missing, "incomplete SDK tree")
    return {
        **sizes,
        "members": len(entries),
        "inventorySha256": digest(encode(entries)),
    }


def inventory(sdk, plan, plan_pin, **options):
    doc = pinned(plan, plan_pin)
    lock = pinned(sdk / LOCK, doc["sdkLockSha256"])
    return {
        **inspect(sdk, expected(doc, lock), **options),
        "revision": doc["revision"],
        "sdkLockSha256": doc["sdkLockSha256"],
        "cliSha256": doc["cliSha256"],
    }
