"""Recheck the reviewed T13 envelope on both sides of the protected queue."""

import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.trials import independent as study
from toolchain.trials.channel import LIMIT, decode, identity, require


def roles(review):
    names = {review[k]["reviewer"].casefold() for k in study.auth.ROLES}
    require(
        review["domainOwner"]["reviewer"] == "hculap" and len(names) == 3,
        "distinct owner, verification and execution decisions required",
    )


def authenticate(config, previous):
    folder = study.endpoint.fixed(config)
    sdk = config["sdk"]
    inputs = study.baseline(folder, sdk, config["subjectSha256"])
    if config["profile"] == "t13-freeze":
        return
    policy = config["policySha256"]
    training = study.envelope(folder / "policy", sdk, inputs, policy)
    roles(
        study.auth.review(
            folder / "review", config["reviewSha256"], policy, time.time_ns()
        )
    )
    if config["profile"] == "t13-replay":
        files = study.original(
            folder, config, inputs[1], config["originalSha256"], previous
        )
        require(
            identity(files) == config["exerciseInputs"], "different extension sources"
        )
        return
    client = dict(config["client"])
    for key in ("permissions", "pack"):
        client.pop(key)
    require(
        set(client)
        == {"format", "model", "reasoning", "binary", "host", "link", "version"},
        "unexpected participant environment",
    )
    _, bound = study.materials(client, inputs[1], training)
    require(bound == config["client"], "substituted extension materials")
    require(
        config["protocolSha256"] == identity(study.session_spec(config)),
        "different extension contract",
    )


if __name__ == "__main__":
    packet = decode(sys.stdin.buffer.read(LIMIT + 1))
    authenticate(packet["trial"], packet["previous"])
