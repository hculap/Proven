"""Read the pinned Admissions as data only, hashing every original member."""
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import zipfile

REV = "7bc62a01b1b08e1fb3c0bacc7dedac2c9d8c3068"
DOMAIN = "a2ed0e123604788828d994ea78ed4d950971d9b1"
NATIVE = "1ea8e78282bd5e0d24c364712ab3346db45d4119"
PINS = {
    # root, name, run, job, artifact, revision, workflow, ZIP, zstd member
    "control": ("control", "iteration-cost", 50967785862, 157345518828, 17509693122, REV, "iteration-cost",
                "d246d1842753743543e631e67b266d1067e370c28dc9a281a7d73f8bd1a8a7fe",
                "1c6547521713a1b1df102a55d5be378136b7bd54a3bf021f2a0b51e7bae04dfd"),
    "native": ("native", "rehearsal-loopback", 50933176059, 157230427534, 17493733926, NATIVE, "iteration-rehearsal",
               "e1c5e583667f755b4f5dd7ba1d4c74d3e7896907327861e0700a891b17ae68ab",
               "aa91655b1a79d085934ab5ec79f4ca2a06fce19b9ddb5cef108dd188ce5622ae"),
    "baseline": ("domain", "iteration-domain-baseline", 50856660266, 156967290874, 17462870624, DOMAIN, "iteration-domain",
                 "bd64fa014a9d22d1947610d2ac9efd628d88986aeba1acf4aec5888268aedbe2",
                 "add03823408b5f57e5b8f4ad3350a1553c59f6594ad30e6ddfceb249f3834d89"),
    "edited": ("domain", "iteration-domain-edited", 50856660266, 156967290733, 17462910569, DOMAIN, "iteration-domain",
               "edacfb268ec9630f04b7ca3713363a3d8111f0100a991e127ef96e6a781c8633",
               "f9cb7a7dbf3c21ef170e5a362e3e0f6b79bbb451bda36577c562dc382a2b6e26"),
    "repair": ("domain", "iteration-domain-repair", 50856660266, 156967290117, 17461934017, DOMAIN, "iteration-domain",
               "ae05354dd1688978738d07605a2b38ddc07dc2d57f0f03016cb033b1ab82c338",
               "6e06c2b699abc2c30c3e4afc3134770d1681138be8a563aefb640fc903d4e93e"),
}
M = 1 << 20


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def typed(obj):
    return sha(encode(obj))


def unique(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate key")
    return result


def invalid(_):
    raise ValueError("nonfinite")


def parsed(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def raw(path, limit=64*M):
    m = path.lstat()
    need(stat.S_ISREG(m.st_mode) and path == path.resolve() and m.st_nlink == 1
         and 0 < m.st_size <= limit, "nonregular input")
    data = path.read_bytes()
    need(len(data) == m.st_size, "short input")
    return data


def inventory(hashes):
    return b"".join((v+"  "+k+"\n").encode() for k,v in sorted(hashes.items()))


def hosted(label, size):
    base, name, run, job, asset, commit, workflow, outer, inner = PINS[label]
    root = Path("/") / base
    r, j, a = (parsed(raw(root / (k+".json"))) for k in ("run","jobs","artifacts"))
    count = 3 if base == "domain" else 1
    need(r["id"] == run and r["path"] == f".github/workflows/{workflow}.yml" and r["event"] == "push"
         and r["repository"]["full_name"] == r["head_repository"]["full_name"] == "hculap/Proven"
         and r["repository"]["id"] == r["head_repository"]["id"] == 1503483368
         and r["actor"]["login"] == r["triggering_actor"]["login"] == "hculap"
         and j["total_count"] == len(j["jobs"]) == a["total_count"] == len(a["artifacts"]) == count, "wrong origin")
    [current] = [row for row in j["jobs"] if row["id"] == job]
    [artifact] = [row for row in a["artifacts"] if row["id"] == asset]
    for row in (r,current):
        need(row["head_sha"] == commit and row["run_attempt"] == 1 and row["head_branch"] == "feat/proven-native"
             and row["status"] == "completed" and row["conclusion"] == "success", "wrong attempt or failed job")
    need(current["run_id"] == run and current["labels"] == ["ubuntu-24.04"]
         and all(step["conclusion"] == "success" for step in current["steps"]), "incomplete job")
    need(artifact["workflow_run"]["id"] == run and artifact["workflow_run"]["head_sha"] == commit
         and artifact["name"] == name+"-1" and artifact["digest"] == "sha256:"+outer
         and artifact["size_in_bytes"] == size and artifact["expired"] is False, "artifact mismatch")
    log = raw(root / (str(job)+".log"))
    need(log.count(("SHA256 digest of uploaded artifact is "+outer).encode()) == 1
         and log.count(("successfully finalized. Artifact ID "+str(asset)).encode()) == 1
         and inner.encode() in log, "job digest mismatch")


def read(label):
    base, name, _, _, _, _, _, outer, inner = PINS[label]
    root = Path("/") / base
    zipped = root / (name+".zip")
    tar = root / (name+".tar.zst")
    data = raw(zipped)
    need(sha(data) == outer and sha(raw(tar)) == inner, "wrong raw archive")
    hosted(label, len(data))
    with zipfile.ZipFile(zipped) as archive:
        [item] = archive.infolist()
        need(item.filename == ("domain" if base=="domain" else "iteration")+".tar.zst"
             and item.file_size == tar.stat().st_size and not item.flag_bits & 1
             and sha(archive.read(item)) == inner, "wrong ZIP member")
    members, modes = {}, {}
    total = 0
    with subprocess.Popen(["/usr/bin/zstd", "-M128MB", "-qdc", "--", str(tar)], stdout=subprocess.PIPE) as stream:
        try:
            with tarfile.open(fileobj=stream.stdout, mode="r|") as archive:
                for item in archive:
                    key = item.name.removeprefix("./")
                    if item.isdir():
                        continue
                    total += item.size
                    need(key not in members and all(k not in ("",".","..") for k in key.split("/"))
                         and item.isreg() and not item.sparse and not item.linkname and not item.mode & 0o6000
                         and len(members)<2000 and 0<=item.size<=128*M and total<=450*M, "unsafe TAR entry")
                    body = archive.extractfile(item).read()
                    need(len(body)==item.size, "short member")
                    members[key], modes[key] = body, item.mode
            tail = stream.stdout.read(10241)
            need(len(tail) <= 10240 and not any(tail) and stream.wait(timeout=10)==0, "archive trailer")
        finally:
            if stream.poll() is None:
                stream.kill()
    hashes = {k:sha(data) for k,data in members.items()}
    if base != "control":
        key = "checksums.txt" if base=="domain" else "iteration.sha256"
        measured = hashes.pop(key)
        need(members[key] == inventory(hashes), "different inventory")
    else:
        measured = sha(inventory(hashes))
    print("Archive", label, len(hashes), total, measured, flush=True)
    return members, modes


def git(*args, stdin=b""):
    return subprocess.check_output(["/usr/bin/git","--no-replace-objects","--git-dir=/git",*args],
                                   input=stdin, timeout=90)


def controller(data):
    table = git("ls-tree","-rlz",REV)
    need(table.endswith(b"\0") and len(table)<4*M, "source roster")
    names = {}
    for row in table[:-1].split(b"\0"):
        info,key = row.decode().split("\t")
        mode,kind,oid,size = info.split()
        need(mode in ("100644","100755") and kind=="blob" and 0<=int(size)<16*M and key not in names
             and not re.search(r"(^|/)\.env(\.|$)|credential|ssh_key|secret|\.pem$",key,re.I), "source shape")
        names[key]=oid,int(size)
    need(len(names)==4486 and sum(k[1] for k in names.values())<=160*M, "source bound")
    stream=git("cat-file","--batch",stdin=b"".join((oid+"\n").encode() for oid,_ in names.values()))
    pos,hashes=0,{}
    for key,(oid,size) in names.items():
        head=f"{oid} blob {size}\n".encode()
        need(stream.startswith(head,pos),"blob header")
        pos+=len(head)
        hashes[key]=sha(stream[pos:pos+size])
        pos+=size
        need(stream[pos:pos+1]==b"\n","blob trailer")
        pos+=1
    roster=inventory(hashes)
    need(pos==len(stream) and sha(roster)=="631a7477f805bafd1d1f94fe52c16684757d7aa9a53151a461332ba4c935cbeb"
         and data["engineering/proven.sha256"]==roster, "source closure")
    inputs={k.removeprefix("engineering/"):sha(v) for k,v in data.items()
            if k.startswith("engineering/") and k!="engineering/proven.sha256"}
    required={".github/workflows/iteration-cost.yml","tests/sdk/probes.py",
              *("toolchain/worker/ticket/"+k for k in ("acquire.py","commission.py","provenance.py","projected.sha256")),
              *("toolchain/iteration/"+k for k in ("cost.txt","experiment.py","guest.sh","probe.py","retained.py",
                "hostcost.py","relay.py","relay.sh","ticket_control.py","witness.py","graph_wire.py","graph_dump.py",
                "loopback/chain.py","admission_control.py","admission_sources.py"))}
    need(inputs=={k:hashes[k] for k in required},"different retained source")
    print("Tracked and retained sources", len(hashes),len(required),sha(roster), flush=True)
    return hashes
