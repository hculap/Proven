"""Pin the disposable Rattle image and its separate source record together."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[1]))
import artifacts as api
from worker.ticket import commission

ROOT = HERE.parents[2] / "out/build/ticket"
RUN = 50908240245
REV = "215f214aaef7036cbd1443308ec26e43ef2bd4fb"
WORKER = "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f"
PROJECTION = "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f"
RELAY = "f86d4161005bc11582ac89e5c98e0206e29aaf72f35970cdaf85b8d1af701a16"
ENGINE = {
    "name": "ticket-engine-1",
    "id": 17484516095,
    "size_in_bytes": 44475568,
    "digest": "sha256:aab606d2f38544529f6866bea312a0ed0dba2abb33b952b85762c66d3087d1e2",
}
RECORD = {
    "name": "ticket-rebuild-1",
    "id": 17482359864,
    "size_in_bytes": 1979019,
    "digest": "sha256:dd06383d54fd837ccd433d9261dcd474d27940152cbb2b860c7eca8f9b06231c",
}
ARCHIVES = {
    "worker": "0e8112558503199b1ecd872c23da1dbdbd4019c012f187bbed90d1c61ac0963e",
    "evidence": "13cf0777c7633623ee6ab96ef6825857e2a1de3d28fb58f9e5425c6746ad5514",
}


def admission():
    return {
        "run": {
            "run": RUN,
            "commit": REV,
            "repository": "hculap/Proven",
            "attempt": 1,
            "branch": "feat/proven-native",
            "workflow": ".github/workflows/ticket-build.yml",
        },
        "engine": ENGINE,
        "record": RECORD,
        "archives": ARCHIVES,
        "worker": WORKER,
        "projection": PROJECTION,
        "sourceId": "3ec75dc0940a2b19",
        "releaseCredit": False,
    }


def selection(projected):
    api.require(type(projected) is bool, "invalid ticket selector")
    return commission.admission() if projected else admission()


def acquire(*, projected=False):
    doc = selection(projected)
    run = doc["run"]["run"]
    api.require(
        api.run_info(run, doc["run"]["commit"], "ticket-build") == doc["run"],
        "wrong worker build",
    )
    ROOT.mkdir(mode=0o700)
    for pin, kind in ((doc["record"], "evidence"), (doc["engine"], "worker")):
        api.require(api.lookup(run, pin["name"]) == pin, "unapproved worker archive")
        directory = ROOT / kind
        api.download(pin, directory)
        api.require(
            [p.name for p in directory.iterdir()] == [kind + ".tar.zst"],
            "unexpected package",
        )
    (ROOT / "build.json").write_text(json.dumps(doc, sort_keys=True) + "\n")


def authenticate(root, *, projected=False):
    doc = selection(projected)
    api.require(
        (root / "build.json").read_text()
        == json.dumps(doc, sort_keys=True) + "\n",
        "wrong ticket metadata",
    )
    for kind, expected in doc["archives"].items():
        p = root / kind / (kind + ".tar.zst")
        api.require(
            p.resolve(strict=True) == p
            and p.stat().st_nlink == 1
            and api.digest(p) == expected,
            "different worker package",
        )

    def get(name):
        return subprocess.check_output(
            [
                "tar",
                "--zstd",
                "-xOf",
                root / "evidence/evidence.tar.zst",
                "evidence/" + name,
            ]
        )

    claims = get("claims.sources")
    api.require(
        get("identity.sha256") == (doc["worker"] + "  worker\n").encode()
        and get("worker.sha256") == (doc["archives"]["worker"] + "  worker.tar.zst\n").encode()
        and get("projected-source.txt") == doc["sourceId"].encode()
        and claims == (HERE / "projected.sha256").read_bytes()
        and hashlib.sha256(claims).hexdigest() == PROJECTION,
        "unbound compiler",
    )
    if projected:
        commission.verify(get)
    return root / "worker/worker.tar.zst"


def stage(root, controls, evidence, *, relay=None, projected=False):
    api.require(
        "GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ,
        "unexpected credentials during staging",
    )
    archive = authenticate(root, projected=projected)
    image = controls / "worker"
    with image.open("xb") as f:
        subprocess.run(
            ["tar", "--zstd", "-xOf", archive, "worker"], stdout=f, check=True
        )
    api.require(api.digest(image) == selection(projected)["worker"], "substituted compiler")
    image.chmod(0o555)
    if relay is not None:
        data = relay.read_bytes().replace(
            b"compiler=/sdk/lib/upstream/rattle/build/rattle\n",
            b"compiler=/operator/controls/worker\n",
        )
        api.require(
            hashlib.sha256(data).hexdigest() == RELAY and len(data) == 1358,
            "different observation wrapper",
        )
        with (controls / "relay.sh").open("xb") as f:
            f.write(data)
    for path in (root / "build.json", root / "evidence/evidence.tar.zst"):
        shutil.copyfile(path, evidence / ("ticket-" + path.name))


if __name__ == "__main__":
    os.umask(0o077)
    api.require(sys.argv[1:] in ([], ["--commission"]), "unexpected arguments")
    acquire(projected=sys.argv[1:] == ["--commission"])
