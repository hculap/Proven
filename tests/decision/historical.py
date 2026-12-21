"""Compare historical observer bytes and exact check IDs. Never issue a live grant."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import zipfile

PUBLIC = Path(__file__).absolute().parents[2] / "docs/evidence/controls-r7/ci"
OBSERVATION = "5ce1bab2aeb7c8f061aa9c3d0758960909b912ed3a257faaddd772c6c2afe644"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(test, error):
    if not test:
        raise ValueError(error)


def pinned(path, pin):
    require(path.is_file() and not path.is_symlink(), "not a direct file")
    data = path.read_bytes()
    require(digest(data) == pin, "mismatched " + path.name)
    return data


def authenticate(path, observation):
    asset = observation["source"]["artifact"]
    outer = pinned(path, asset["digest"].removeprefix("sha256:"))
    require(len(outer) == asset["size_in_bytes"], "wrong zip size")
    with zipfile.ZipFile(io.BytesIO(outer)) as z:
        require(z.namelist() == ["decision-ci.tar.zst"], "wrong container")
        archive = z.read("decision-ci.tar.zst")
    require(digest(archive) == observation["archiveSha256"], "wrong tar stream")
    data = subprocess.run(
        ["zstd", "-qd"], input=archive, capture_output=True, check=True
    ).stdout
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as reader:
        for item in reader:
            if item.isdir():
                continue
            name = item.name
            require(item.isreg() and name not in files, "duplicate or special member")
            files[name] = reader.extractfile(item).read()
    manifest = files.pop("checksums.txt")
    require(digest(manifest) == observation["checksumsSha256"], "wrong checksums")
    expected = "".join(f"{digest(files[k])}  {k}\n" for k in sorted(files))
    require(manifest == expected.encode(), "incomplete manifest")
    return files


def check(directory, row, expected):
    opening = row["check"]
    ending = row["publication"]
    found = json.loads((directory / f"{opening['id']}.json").read_bytes())
    for key in ("id", "name", "external_id", "head_sha", "started_at"):
        require(found[key] == opening[key], "different check " + key)
    require(
        found["app"]["id"] == opening["app"]["id"] == 15368
        and found["id"] == ending["checkId"]
        and found["external_id"] == ending["externalId"]
        and found["name"] == "Proven / reviewed-acceptance"
        and found["status"] == "completed"
        and found["conclusion"] == ending["conclusion"] == expected,
        "different status or authority",
    )
    return found["id"]


def review(directory):
    observation = json.loads(pinned(PUBLIC / "authenticated.json", OBSERVATION))
    files = authenticate(directory / "observer.zip", observation)
    prefix = "record/review/"
    raw = files[prefix + "review.json"]
    require(digest(raw) == observation["reviewSha256"], "different review")
    scope = json.loads(raw)
    require(
        scope["controls"] == observation["observations"] == 61
        and not any(scope[k] for k in ("checkerRerun", "applicationRun", "statusWrite")),
        "different scope",
    )
    actual = {
        k.removeprefix(prefix): digest(v)
        for k, v in files.items() if k.startswith(prefix) and k != prefix + "review.json"
    }
    require(scope["observations"] == actual, "different indexed observations")
    controls = {k for k in actual if k.startswith("controls/")}
    require(len(controls) == scope["controls"], "missing control")
    require(
        {f"controls/{p.name}" for p in (PUBLIC / "controls").iterdir()} == controls,
        "different control roster",
    )
    for k in controls | {"review.json", "original.json", "publisher.json"}:
        require(pinned(PUBLIC / k, digest(files[prefix + k])) == files[prefix + k], k)
    for left, right in (("before", "after"), ("positive", "restored")):
        require(actual[left + ".json"] == actual[right + ".json"], "inconsistent restoration")
    record = json.loads(files[prefix + "original.json"])
    return {
        "scope": "HISTORICAL_COMPARISON_ONLY",
        "members": len(files),
        "controls": len(controls),
        "success": check(directory, record["primary"], "success"),
        "failure": check(directory, record["negative"], "failure"),
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("directory", type=Path)
    print(json.dumps(review(cli.parse_args().directory), sort_keys=True))
