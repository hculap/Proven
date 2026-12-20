"""Read the actual SI04 refusal records and compare each preserved generation and control."""

import base64
import copy
import hashlib
from pathlib import Path

import audit
import products
import trust
from common import REPO, checksum, direct, read, require, sha

NEGATIVES = {
    "other-key": "signature or signer identity",
    "wrong-signer": "signature or signer identity",
    "wrong-tools": "manifest identity or compatibility",
    "wrong-target": "unsupported target",
    "invalid-signature": "signature or signer identity",
    "modified-manifest": "signature or signer identity",
    "corrupt-sbom": "sbom bytes",
    "corrupt-archive": "archive bytes",
    "rollback": "downgrade or stale update",
}


def generation(folder, active, authority, state, signature):
    manifest = read(folder / "manifest.json")
    products.same_release(active, manifest)
    version = trust.policy_fields(active)
    stem = f"proven-{version}-r{active['sequence']}-{trust.PLATFORM}"
    subject = {"file": stem + ".manifest.json", "sha256": sha(folder / "manifest.json")}
    signature(read(folder / "verification.json"), subject, active)
    require(
        manifest["format"] == "proven.release.v1"
        and manifest["package"] == stem
        and sha(folder / "sbom.json") == manifest["sbom"]["sha256"]
        and (folder / "policy.sha256").read_text().strip() == sha(authority)
        and state["active"] == f"releases/{stem}/sdk"
        and state["cliSha256"] == manifest["cliSha256"]
        and state["lockSha256"] == manifest["sdkLockSha256"]
        and checksum(state["treeSha256"])
        and state["members"] > 0,
        "different authenticated installation",
    )
    return {
        "package": stem,
        "subject": subject["sha256"],
        "sigstore": sha(folder / "sigstore.json"),
        "treeSha256": state["treeSha256"],
        "archive": manifest["archive"]["sha256"],
    }


def policy_changes(root, work, policy):
    changed = {}
    for key in ("other-key", "wrong-signer", "wrong-tools", "wrong-target"):
        expected = copy.deepcopy(policy)
        if key == "other-key":
            expected["trustedRootSha256"] = sha(root / "anchor/other.jsonl")
        elif key == "wrong-signer":
            v = policy["signerRevision"]
            expected["signerRevision"] = ("0" if v[0] != "0" else "1") + v[1:]
        elif key == "wrong-tools":
            expected["compatibility"]["bazel"] = "0.0.0"
        else:
            expected["compatibility"]["target"] = "aarch64-linux"
        changed[key] = work / (key + ".policy.json")
        require(expected != policy and read(changed[key]) == expected, "incorrect policy control " + key)
    return changed


def single_byte(path, record):
    n = direct(path).stat().st_size
    where = record["offset"]
    require(
        n > 0 and where == n // 2 and path.name == record["file"] and sha(path) == record["beforeSha256"],
        "changed mutation subject",
    )
    h = hashlib.sha256()
    with path.open("rb") as stream:
        index = 0
        while raw := stream.read(1024 * 1024):
            at = where - index
            if 0 <= at < len(raw):
                before = raw[at : at + 1]
                replacement = bytes([before[0] ^ 1])
                require(
                    record["originalByte"] == before.hex() and record["replacementByte"] == replacement.hex(),
                    "wrong altered byte",
                )
                raw = raw[:at] + replacement + raw[at + 1 :]
            h.update(raw)
            index += len(raw)
    require(
        index == n and h.hexdigest() == record["afterSha256"] != record["beforeSha256"], "changed mutation"
    )


def asset_changes(root, work, release):
    current = root / "first/assets" / release["package"]
    signed = read(current.parent / (current.name + ".sigstore.json"))
    invalid = read(work / "invalid-signature.sigstore.json")
    (known,) = signed["dsseEnvelope"]["signatures"]
    (altered,) = invalid["dsseEnvelope"]["signatures"]
    before = base64.b64decode(known["sig"], validate=True)
    after = base64.b64decode(altered["sig"], validate=True)
    require(len(before) > 16 and after == before[:-1] + bytes([before[-1] ^ 1]), "bad signature stimulus")
    altered["sig"] = known["sig"]
    require(invalid == signed, "additional signature changes")
    original = direct(current.parent / (current.name + ".manifest.json"))
    require(
        (work / "modified.manifest.json").read_bytes() == original.read_bytes() + b"\n",
        "different manifest stimulus",
    )
    for key in ("archive", "sbom"):
        single_byte(current.parent / release[key]["file"], read(work / ("corrupt-" + key + ".mutation.json")))


def observation(folder, case, policy, roots, before, after):
    event = read(folder / "process.json")
    launch = read(folder / "invocation.json")
    argv = launch["argv"]
    reason = NEGATIVES.get(case)
    require(
        launch["before"] == before
        and read(folder / "after.json") == after
        and (not reason or before == after)
        and launch["clock"] == "CLOCK_MONOTONIC"
        and launch["installerSha256"] == sha(REPO / "release/install.sh")
        and launch["policySha256"] == sha(policy)
        and launch["trustedRootsSha256"] == sha(roots)
        and len(argv) == 8
        and argv[:2] == ["/bin/bash", "-p"]
        and Path(argv[2]).parts[-2:] == ("release", "install.sh")
        and argv[3] == ("install" if case == "initial" else "update")
        and Path(argv[4]).name == policy.name
        and Path(argv[5]).name == roots.name
        and event["status"] == (3 if reason else 0)
        and 0 < event["startNs"] < event["endNs"]
        and event["stdoutSha256"] == sha(folder / "stdout")
        and event["stderrSha256"] == sha(folder / "stderr"),
        "wrong update history " + case,
    )
    if reason:
        diagnostic = (folder / "stderr").read_text().rstrip()
        require(diagnostic.endswith("REFUSED " + reason), "wrong refusal " + case)
        if reason == "signature or signer identity":
            require(diagnostic.removesuffix("REFUSED " + reason).strip(), "no verifier diagnostic")
    return {
        "process": sha(folder / "process.json"),
        "status": event["status"],
        "start": event["startNs"],
        "end": event["endNs"],
        "prefix": argv[-1],
        "refusal": reason,
    }


def history(root, data, signature):
    capture = root / "update/evidence"
    work = capture / "signed-update"
    pair = read(work / "observations.json")
    report = read(capture / "result.json")
    require(
        report["mode"] == "update"
        and report["observed"] == pair
        and pair["status"] == "OBSERVED"
        and report["reviewRequired"] == pair["reviewRequired"]
        and audit.sample(capture / "update-driver")["exit"] == 0,
        "incomplete update observations",
    )
    anchor = root / "anchor"
    current = anchor / "policy.json"
    previous = anchor / "previous.json"
    original, new = pair["initial"], pair["updated"]
    earlier = generation(capture / "signatures/initial", data.old, previous, original, signature)
    later = generation(capture / "signatures/updated", data.profile, current, new, signature)
    require(
        earlier["treeSha256"] != later["treeSha256"]
        and original["active"] != new["active"]
        and original["cliSha256"] != new["cliSha256"]
        and earlier["archive"] != later["archive"] == data.manifest["archive"]["sha256"]
        and later["subject"] == data.subject["subject"]["sha256"]
        and later["sigstore"] == data.subject["payload"][data.subject["bundle"]],
        "failed or unrelated upgrade",
    )
    changed = policy_changes(root, work, data.profile)
    asset_changes(root, work, data.manifest)
    results = {}
    for case in ("initial", *(key for key in NEGATIVES if key != "rollback"), "update", "rollback"):
        policy = previous if case in ("initial", "rollback") else changed.get(case, current)
        before = None if case == "initial" else new if case == "rollback" else original
        after = new if case in ("update", "rollback") else original
        roots = anchor / ("other.jsonl" if case == "other-key" else "trusted_root.jsonl")
        row = observation(work / case, case, policy, roots, before, after)
        if results:
            prior = results[next(reversed(results))]
            require(
                prior["end"] <= row["start"] and prior["prefix"] == row["prefix"], "discontinuous history"
            )
        results[case] = row
    return {
        "initial": earlier,
        "updated": later,
        "trace": results,
        "reviewRequired": report["reviewRequired"],
    }
