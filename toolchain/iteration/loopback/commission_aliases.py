"""Separate Bazel's seven development links from the executed library products.

Only these configured Symlink actions are allowed. Never dereference a link
while collecting the inventory, even if its absolute guest path exists.
"""
import os
import stat

from common import checksum, direct, parse, read, require, sha, write
from toolchain.iteration.loopback import commission_audit as audit
from toolchain.iteration.loopback.reload_review import exact, positive, raw

# Pinned bazel/rules.bzl:119-126 and the 50959062504 cold graph.
KEY = "c90914cc1e7ea06f84518cf4f179e63dbd20dad9358a550644494828e4a4ed28"
NAMES = ("access", "alloc", "core", "global", "heap", "os", "std")
LINKS = {f"{audit.PREFIX}library/{name}/{name}.rts":
         f"{audit.PREFIX}library/{name}/{name}.rto" for name in NAMES}
FORMAT = "proven.bazel-library-aliases.v1"


def graph_edges(query):
    data = parse(query)

    def indexed(group):
        entries = data[group]
        mapping = {positive(row["id"]): row for row in entries}
        require(len(entries) == len(mapping), "ambiguous graph index")
        return mapping

    paths, files = indexed("pathFragments"), indexed("artifacts")
    sets, targets, configs = (indexed(k) for k in ("depSetOfFiles", "targets", "configuration"))

    def path(number):
        node = files[positive(number)]
        i = positive(node["pathFragmentId"])
        seen, parts = set(), []
        while i:
            require(i not in seen and len(parts) < 256, "invalid configured path")
            seen.add(i)
            row = paths[i]
            name = row["label"]
            require(isinstance(name, str) and name not in ("", ".", "..") and "/" not in name,
                    "ambiguous configured name")
            parts.append(name)
            i = positive(row["parentId"]) if "parentId" in row else None
        return "/".join(reversed(parts))

    links = {}
    for action in data["actions"]:
        if action["mnemonic"] != "Symlink":
            continue
        outputs = [path(i) for i in action["outputIds"]]
        if not any(p.startswith(audit.PREFIX) for p in outputs):
            continue
        [link] = outputs
        [group] = action["inputDepSetIds"]
        inputs = sets[group]
        [target] = inputs["directArtifactIds"]
        name = link.split("/")[-1].removesuffix(".rts")
        require(link in LINKS and link not in links and not inputs.get("transitiveDepSetIds")
                and target != action["primaryOutputId"] and action["primaryOutputId"] == action["outputIds"][0]
                and files[target].get("isTreeArtifact", False) is False
                and files[action["primaryOutputId"]].get("isTreeArtifact", False) is False
                and action["executionPlatform"] == "@@platforms//host:host" and action["actionKey"] == KEY
                and configs[action["configurationId"]]["checksum"] == audit.h.CONFIG
                and targets[action["targetId"]]["label"] == f"@@rattle+//library/{name}:{name}",
                "unrecognized SDK symlink action")
        links[link] = path(target)
    exact(links, LINKS, "unrelated or incomplete SDK development links")
    return links


def scan(root):
    direct(root, True)
    products, links, pending = {}, {}, [root]
    while pending:
        for path in pending.pop().iterdir():
            key = audit.PREFIX + path.relative_to(root).as_posix()
            member = path.lstat()
            if stat.S_ISDIR(member.st_mode):
                pending.append(direct(path, True))
                continue
            require(member.st_nlink == 1, "hard-linked library member")
            if stat.S_ISLNK(member.st_mode):
                links[key] = os.readlink(path)
            else:
                products[key] = sha(path)
            after = path.lstat()
            require((after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns,
                     after.st_ctime_ns, after.st_nlink) ==
                    (member.st_dev, member.st_ino, member.st_mode, member.st_size, member.st_mtime_ns,
                     member.st_ctime_ns, 1), "library member changed during collection")
    return products, links


def check(links, edges, products):
    require(type(links) is dict and links.keys() == edges.keys() == LINKS.keys()
            and not products.keys() & links.keys(), "wrong SDK alias roster")
    for link, dest in edges.items():
        require(links[link] in (audit.EXEC + dest, dest.rsplit("/", 1)[1])
                and dest in products and checksum(products[dest]), "unrelated SDK link target " + link)


def collect(out, root):
    products, links = scan(root)
    write(out / "commission-aliases.json", {"format": FORMAT, "links": links, "releaseCredit": False})
    check(links, LINKS, products)
    write(out / "commission-products.json", products)


def verify(out, query, products):
    data = read(out / "commission-aliases.json")
    exact(data, {"format": FORMAT, "links": data["links"], "releaseCredit": False}, "wrong SDK link evidence")
    check(data["links"], graph_edges(raw(query)), products)
