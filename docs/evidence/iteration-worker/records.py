"""Replay direct Rattle timing evidence and recompute each primary comparison.

Only read pinned platform ZIPs and API replies. No imported target code. These
are measurements, never a proof or a release decision. A recorded failure is
part of the expected history and remains a failure in the returned ledger.
"""

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

RUNS = {
    "25": (50963257650, "094bf35b588da8d6134d862d460ab79a0c21792a"),
    "24": (50961092977, "d18e1ee727edd8f811a60c1bddbb21ebd0efb198"),
    "22": (50935217515, "b1667ccd0c4a6c47f899dc60e58cfc0327870ef9"),
    "20": (50929110900, "277cf4afd2e23d57e7fe23cbd3e5404bd4191cdb"),
    "17": (50929084658, "a0993eb8a9a8e1bee4c69d661dfa7b5e0343b6d2"),
    "19": (50929089275, "3582fd5408eb87bf55f9a6d067596f3a9cbf5efc"),
    "21": (50929116709, "c851b77113f79bb3a584ca65fa7e91e24a02d0c1"),
    "18": (50921062205, "bc725080bd662941ab37659ed4e7c30e95e6cd4d"),
    "16": (50914440214, "2fdce45ef267a058a61b7ff5214819b4888c3445"),
    "15": (50906071955, "3f6f4b60adfb7431f594a2a493948dbc4877f952"),
    "14": (50900848219, "809898772a3931716c203fc6ccbd0a34b28e491c"),
    "12": (50896884056, "90c17328f29a97dd62dccdaf15b4f01b3dbc78eb"),
    "11": (50890801892, "6457c2fc464b4ba0639609df5d50006fbbcf2b5a"),
    "10": (50885971041, "f75c671e3ac5fc51d49d6021a42bb292072238a2"),
    "9": (50883269017, "a9cc00e23249746c516dc0f9fb22b3b26216ca34"),
    "3b": (50862851183, "cf16e8fb7b72a6c5c9e57b344ecf5a789235a58c"),
    "4b": (50874423504, "f06fc80feb37cba0e836104d8de8eb685c674b65"),
    "5": (50870803290, "54e4af2fc65b27dc1007222adc3f9493872bc872"),
    "6": (50871517483, "82dd0f9078138c70b36b234e23cb8afeec4b7c97"),
    "7": (50876579650, "a2a9e015c82dff6c3c63244ab8baede4c7d6203c"),
    "8": (50878379683, "eea3107da7e46e54f1ff65a4f2e0481be75c5569"),
}
ZIP = {
    "25": "2f0789123b986e11bebec760305f20b28f61d40cf4ca4e7c91eceb9464744d87",
    "24": "b3b58ba326efac847a3281a0afd2da2dee71cb2a004c778135e768f62aa5902c",
    "22": "b839251d1d37ce8aa5aded14079b7fdb9b0845fdfffda56225720a2686dc7bb8",
    "20": "c37d006f6e6a079a37362f09c3bf5144de5f7b2cb9919560b4d2d3314b0b384a",
    "17": "7338e79f09c1fcffb45f1656404a4633e957bdfe65e3db05d23214e59fcc24be",
    "19": "9579616163f1837a957c54b188b6c71d5da4bec7862063703e8861237d168d05",
    "21": "4b55613121da7c162c4fd932f8cb28f1b3704f6475c748f57bb5bc1a1141baff",
    "18": "ad0fafbcd81d80aa6dc3d1aa96a675d3a3b3776d416eccdea0d3026fd104f34d",
    "16": "d67d72c9c324302a1bb04b21253c3e94a28457d7777ec7a519512b0ae45bd302",
    "15": "e6c2ebb30833be417b5b1d9992408853bc27fa4481d9dc94f6081e0afee27fdb",
    "14": "d48b309e7836f1a0ac69f8357f9eadd2157f78a5745feab322e073046490f9b1",
    "12": "ae8db7611605716f24fb269f96d93a4ef4c6d38f876231e1319751d6d4963d1a",
    "11": "dc07bb21fa9234443d2a6aaee93b5f160a015b793509cb9ccd7c6c6408234c52",
    "10": "4638c2bd9eda14b46a31d977f63502726ff07f0ceb4fde011df455e829a4707c",
    "9": "34abe94b9f804a3033a19c34504636047fc9bfca54f16ae5232a754842ac76c4",
    "3b": "ea515a5a9bf36be96d47442c57bb6181a72da8d71e03561d83b34ebebf7232df",
    "4b": "2d9ff5a1af1866def8af5ff3190483b439009b2ac7da92b0d8661e66538c56d6",
    "5": "ffbffc9e0c32a99aa384a5fc640cfbde2cc9f7a88ddb4952dd990b235bd41551",
    "6": "674cb664a7af3e6e368d2c4ab234cad156fb91dc31e4f6f7e73806b1773cb54b",
    "7": "b4092444e79a1acb49e595431fd7836008d27007982dd65210a72d2cf4d92c0b",
    "8": "8c69ba762b05ff0ea325283fc487f9eaae0f0b0261702b28e6fef3e08cb778b8",
}
PROVENANCE = "bazel-out/k8-fastbuild/bin/"
COMPILER = PROVENANCE + "trusted/compiler"
FILES = {"hello" + s for s in ["", ".rtb", ".rtg", ".theorem", ".tests.theorem", ".verdict"]}
THEOREMS = {"hello.theorem", "hello.tests.theorem"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pairs(rows):
    obj = dict(rows)
    require(len(obj) == len(rows), "duplicate JSON key")
    return obj


def parse(data):
    return json.loads(data, object_pairs_hook=pairs)


def valid(value):
    return re.fullmatch(r"[a-f0-9]{64}", value) is not None


def read(folder, phase):
    run, revision = RUNS[phase]
    meta = parse((folder / "run.json").read_bytes())
    [job] = parse((folder / "jobs.json").read_bytes())["jobs"]
    [item] = [
        a for a in parse((folder / "artifacts.json").read_bytes())["artifacts"]
        if a["name"] == "worker-study-1"
    ]
    require(
        meta["id"] == job["run_id"] == item["workflow_run"]["id"] == run
        and meta["head_sha"] == job["head_sha"] == item["workflow_run"]["head_sha"] == revision
        and meta["run_attempt"] == job["run_attempt"] == 1
        and meta["path"] == ".github/workflows/worker-study.yml"
        and meta["status"] == job["status"] == "completed"
        and meta["actor"]["login"] == meta["triggering_actor"]["login"] == "hculap"
        and meta["head_branch"] == "feat/proven-native"
        and meta["conclusion"] == job["conclusion"] in ("success", "failure")
        and job["name"] == "phases",
        "platform metadata",
    )
    raw = (folder / "worker-study.zip").read_bytes()
    require(
        sha(raw) == ZIP[phase] and item["digest"] == "sha256:" + ZIP[phase]
        and len(raw) == item["size_in_bytes"], "wrong capture",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(archive.namelist() == ["iteration.tar.zst"], "unexpected package")
        packed = archive.read("iteration.tar.zst")
    with subprocess.Popen(
        ["/usr/bin/zstd", "-dc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={}
    ) as z:
        data, _ = z.communicate(packed)
        require(z.returncode == 0, "bad zstd")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            require(
                not path.is_absolute() and ".." not in path.parts
                and (member.isdir() or member.isfile()), "irregular evidence",
            )
            if member.isdir():
                continue
            key = path.as_posix()
            require(key not in files, "repeated record")
            files[key] = tar.extractfile(member).read()
    require(parse(files["runner.json"])["controller"] == revision, "unrelated controller")
    require(parse(files["runner.json"])["runId"] == f"gh-{run}-1", "run id mismatch")
    return files, {
        "id": run, "revision": revision, "conclusion": job["conclusion"], "job": job["id"],
        "artifact": item["id"], "zip": ZIP[phase], "packed": sha(packed),
    }


def spawns(data):
    text = data.decode()
    decoder = json.JSONDecoder(object_pairs_hook=pairs)
    i = 0
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        row, i = decoder.raw_decode(text, i)
        if row["targetLabel"].startswith("//app:"):
            yield row


def control(files, role, driver):
    prefix = f"result/{role}/"
    command = parse(files[prefix + "command.json"])
    require(
        command["exit"] == 0 and command["argv"] == [
            "/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc", "--batch", "build",
            "--define", "checked=off", "--lockfile_mode=error", "--jobs=4", "--disk_cache=",
            "--@rattle//bazel:rattle=//trusted:driver",
            f"--execution_log_json_file=/result/{role}/spawns.json",
            f"--build_event_json_file=/result/{role}/events.jsonl", "//app:hello",
        ], "different control command",
    )
    raw = files[prefix + "spawns.json"]
    expected = {"hello" + k: v for k, v in [
        ("", "RattlePublish"), (".rtb", "RattleBodies"), (".theorem", "RattleTheorem"),
        (".tests.theorem", "RattleTheorem"), (".verdict", "RattleVerdict"),
    ]}
    products = {}
    for row in spawns(raw):
        keys = [k for k in expected if PROVENANCE + "app/" + k in row["listedOutputs"]]
        [key] = keys
        require(
            row["runner"] in ("linux-sandbox", "processwrapper-sandbox")
            and row["cacheHit"] is False and row["exitCode"] == 0 and not row["status"]
            and row["mnemonic"] == expected.pop(key)
            and row["targetLabel"] == ("//app:hello.tests" if key.endswith(".tests.theorem") else "//app:hello"),
            "control is not a fresh application action",
        )
        inputs = pairs([(v["path"], v.get("digest", {}).get("hash")) for v in row["inputs"]])
        if key == "hello":
            require(
                row["commandArgs"] == [
                    "/bin/bash", "-c", 'cp "$1" "$2"', "",
                    PROVENANCE + "app/hello.verdict", PROVENANCE + "app/hello",
                ], "different publisher",
            )
            copied = inputs[PROVENANCE + "app/hello.verdict"]
        else:
            require(row["commandArgs"][0] == COMPILER and inputs[COMPILER] == driver, "wrong executable")
        for value in row["actualOutputs"]:
            name = value["path"].removeprefix(PROVENANCE + "app/")
            if name in FILES:
                token = value["digest"]["hash"]
                require(valid(token) and name not in products, "duplicate control output")
                products[name] = token
            else:
                require(".cache/" in name, "unexpected control output")
    require(
        not expected and products.keys() == FILES and products["hello"] == products["hello.verdict"] == copied,
        "missing verdict, theorem or publication",
    )
    return {
        "products": products, "spawns": sha(raw), "bep": sha(files[prefix + "events.jsonl"]),
        "command": sha(files[prefix + "command.json"]), "elapsedNs": command["elapsedNs"],
    }


def fresh_actions(files, label, reference, plan, driver, got):
    """Compare every fresh product and the exact fixed proof vectors (phase 25)."""
    require(plan["caches"] == {}, "fresh compiler received prior inputs")
    baseline = f"result/{reference}/spawns.json"
    products, seen = {}, set()
    for row in spawns(files[baseline]):
        for output in row["actualOutputs"]:
            key = output["path"].removeprefix(PROVENANCE + "app/")
            value = output["digest"]["hash"]
            require(valid(value) and key not in products, "missing or repeated control product")
            products[key] = value
        kind = row["mnemonic"]
        if kind not in ("RattleTheorem", "RattleVerdict"):
            continue
        direct = row["commandArgs"]
        role = "verdict" if kind == "RattleVerdict" else "tests" if "--tests" in direct else "theorem"
        if label == "broken" and role != "theorem":
            continue
        base = f"result/{label}-{role}/"
        if label == "detail":
            call = parse(files[base + "command.json"])
            require(call["exit"] == 0 and call["environment"].keys()
                    == {"PROVEN_PHASES", "ANTT_CACHE_DEBUG", "GLIBC_TUNABLES"},
                    "unexpected detail invocation")
            args = call["argv"]
        else:
            report = parse(files[base + "session.json"])
            number = {"baseline": 1, "change": 2, "repeat": 3, "broken": 4, "repair": 1}[label]
            index = {"theorem": 1, "tests": 2, "verdict": 3}[role] + (3 if label == "repair" else 0)
            job = f"{index}-{role}"
            call = parse(files[f"result/sessions/{job}/inputs.json"])
            refused = label == "broken"
            require(report["job"] == job and report["request"] == f"{number:02x}"
                    and report["answer"] == ("" if refused else f"505601{number:02x}")
                    and report["exit"] == (1 if refused else None)
                    and call["kind"] == role and call["sha256"] == driver
                    and call["environment"].keys() == {"GLIBC_TUNABLES"}
                    and call["argv"][1] == "--proven-session-v1", "different session inputs or reply")
            args = call["argv"][:1] + call["argv"][2:]
        root = "/work/roles/" + ("detail" if label == "detail" else "active") + "/"
        require(
            all(a.startswith(PROVENANCE + "app/") and b == root + Path(a).name
                for a, b in plan["mappings"].items())
            and args == [plan["mappings"].get(v, v) for v in direct]
            and args.count("--threads") == 1 and args[args.index("--threads") + 1] == "12"
            and role not in seen, "different full proof vector",
        )
        seen.add(role)
    require(len(products) == 388, "unexpected fresh control roster")
    if label == "broken":
        require(seen == {"theorem"} and all(k.startswith("hello.theorem.cache/") for k in got)
                and len(got) == 121, "unexpected rejected result")
    else:
        require(seen == {"theorem", "tests", "verdict"} and products == got,
                "fresh primary or ancillary mismatch")


def split_differences(files, got):
    """Preserve the rejected split result without granting ancillary equivalence."""
    reference = parse(files["result/detail.outputs.json"])["files"]
    mismatch = sorted(k for k in got.keys() & reference.keys() if got[k] != reference[k])
    missing = sorted(reference.keys() - got.keys())
    prefix = "hello.verdict.cache/"
    changed = {"Program.oantt", "judged", "records/Program.decls.oantt",
               "Rattle-std-crate-typing.piece'122452.oantt",
               *(f"Rattle-{k}-crate-typing.oantt" for k in ("access", "alloc", "core", "global", "heap", "os"))}
    require(not got.keys() - reference.keys() and len(missing) == 28
            and set(mismatch) == {prefix + k for k in changed}, "unexplained native split differences")
    return {"reference": "detail", "different": mismatch, "absentInUpper": missing,
            "equivalent": False}


def meter(files, phase):
    # Exact measured labels, sorted as ASCII with one newline per name.
    # This rejects a deleted counter replaced with an unrelated one.
    roster = {
        "14": ((57, "f5e166571ce1eafc7fbeedaf23ccac87962a95ad0a91a6b813db2391aa52dbe9"),
               (61, "65ebb9068b8c8c85291870072898bbaf9b789524aff61a1190d7f3152a467a5c")),
        "16": ((100, "4773d14b7af6f5a7a91d3162da5313ed0cc634378fc540c30405f2f1f05c5821"),
               (104, "eda0836e860c72062e3835600e8b568171813916d483f263bb1c7b4238c42cef")),
        # The unseeded verdict walks the fresh graph. It emits walks.walk
        # instead of artifact.open_by_need, standing.mark_now and standing.stands_below.
        "25": ((57, "f5e166571ce1eafc7fbeedaf23ccac87962a95ad0a91a6b813db2391aa52dbe9"),
               (59, "33acc9e543715dbfc5675a2628d28f1b6272be669e7fd10ff45927787f11fd8d")),
    }["14" if phase == "18" else phase]
    results = {}
    for role in ("theorem", "tests", "verdict"):
        expected, labels = roster[int(role == "verdict")]
        base = f"result/detail-{role}/"
        stream = files[base + "stderr"]
        invocation = files[base + "command.json"]
        command = parse(invocation)
        require(command["exit"] == 0 and command["elapsedNs"] > 0
                and command["environment"]["PROVEN_PHASES"] == "1"
                and command["argv"][1] == ("verdict" if role == "verdict" else "theorem"),
                "unexpected instrumented command")
        counters = {}
        for line in stream.splitlines():
            if not line.startswith(b"profile-v1"):
                continue
            match = re.fullmatch(rb"profile-v1 ([a-z_]+\.[a-z_]+) ([0-9]+) ([0-9]+) ([0-9]+)", line)
            require(match, "invalid meter line")
            label = match[1].decode()
            count, inclusive, exclusive = map(int, match.groups()[1:])
            require(label not in counters and count > 0 and 0 <= exclusive <= inclusive,
                    "invalid meter counts")
            counters[label] = [count, inclusive, exclusive]
        require(len(counters) == expected
                and sha("".join(name + "\n" for name in sorted(counters)).encode()) == labels
                and counters["checks.check_modules_once"][0] == 1
                and counters["graph.load_roots"][0] == 1, "missing profile samples")
        results[role] = {
            "commandSha256": sha(invocation), "stderrSha256": sha(stream),
            "elapsedNs": command["elapsedNs"], "counters": counters,
        }
    return results


def replay(base, phase):
    files, meta = read(base / str(RUNS[phase][0]), phase)
    evidence = "engineering/evidence/"
    compiler = files[evidence + "identity.sha256"].decode().split()[0]
    require(valid(compiler), "wrong compiler")
    retained = {}
    for folder in ("production", "independent"):
        retained[folder] = control(files, folder, compiler)
    guest = parse(files["guest/process.json"])
    require(
        guest["stderrSha256"] == sha(files["guest/stderr"])
        and guest["stdoutSha256"] == sha(files["guest/stdout"])
        and guest["endNs"] - guest["startNs"] == guest["elapsedNs"] > 0,
        "guest records changed",
    )
    cases = {}
    reports = sorted(k for k in files if k.startswith("result/") and k.endswith(".outputs.json"))
    mismatch = {}
    proofs = {}
    for name in reports:
        label = name.split("/")[1].removesuffix(".outputs.json")
        prefix = "result/" + label
        plan = parse(files[prefix + ".inputs.json"])
        raw = parse(files[name])
        hashes = raw["files"]
        require(
            raw["releaseCredit"] is plan["releaseCredit"] is False
            and raw["elapsedNs"] == raw["finishedNs"] - raw["startedNs"] > 0
            and all(valid(value) for value in hashes.values()), "invalid measured action sequence",
        )
        selected = {k: v for k, v in hashes.items() if ".cache/" not in k}
        proofs[label] = plan["source"]
        wanted = retained["production" if label == "baseline" else "independent"]["products"]
        if label == "broken":
            text = files["result/broken-theorem/stderr"]
            require(
                raw["outcomes"] == {"theorem": 1}
                and not selected and b"error: this hole needs " in text
                and b"app/proofs/Lib.antt:9:41" in text,
                "different refusal",
            )
        else:
            require(
                raw["outcomes"] == {k: 0 for k in ("bodies", "theorem", "tests", "verdict", "publish")}
                and selected.keys() == FILES and selected["hello"] == selected["hello.verdict"],
                "incomplete positive observation",
            )
            diff = {k: v for k, v in selected.items() if v != wanted[k]}
            if diff:
                mismatch[label] = diff
            key = prefix + ".comparisons.json"
            if key in files:
                actual = parse(files[key])
                require(
                    len(actual) == 6 and {Path(k).name for k in actual} == FILES
                    and all(v == [selected[Path(k).name], wanted[Path(k).name]] for k, v in actual.items()),
                    "changed comparison",
                )
            else:
                require(phase in ("7", "8", "9") and label != "baseline", "missing comparison")
        caches = {k: v for k, v in hashes.items() if k not in selected}
        cases[label] = {
            "inputsSha256": sha(files[prefix + ".inputs.json"]), "outputsSha256": sha(files[name]),
            "elapsedNs": raw["elapsedNs"], "parallel": raw["parallel"], "cacheFiles": len(caches),
            "cacheMapSha256": sha(json.dumps(caches, sort_keys=True, separators=(",", ":")).encode()),
            "compared": len(selected),
        }
        decoder = prefix + ".decoder.json"
        if phase == "25":
            fresh_actions(files, label, "production" if label == "baseline" else "independent",
                          plan, compiler, hashes)
        if phase == "24" and label in ("change", "repeat", "repair"):
            cases[label]["splitMismatch"] = split_differences(files, hashes)
        if decoder in files:
            cases[label]["decoderSha256"] = sha(files[decoder])
    require(
        {"baseline", "change", "broken", "repair", "repeat", "detail"} <= cases.keys()
        and proofs["baseline"] != proofs["change"]
        and proofs["broken"] == {
            **proofs["change"],
            "proofs/Lib.antt": "ac48423d2ba86996d41551f0c29afe480e29509d5018eef02d2be08de4bb7aa6",
        }
        and all(proofs[k] == proofs["change"] for k in cases if k not in ("broken", "baseline")),
        "different view sequence",
    )
    if mismatch:
        require(
            meta["conclusion"] == "failure" and guest["exit"] != 0
            and mismatch.keys() == {"change", "repeat"}
            and all(row.keys() == THEOREMS for row in mismatch.values())
            and b"differs from fresh build" in files["guest/stderr"],
            "unrecognized discrepancy",
        )
    else:
        require(
            meta["conclusion"] == "success" and guest["exit"] == 0
            and parse(files["result/findings.json"]) == {"failed": [], "releaseCredit": False},
            "unsuccessful control",
        )
    return {
        **meta, "releaseCredit": False, "driver": compiler,
        "sourceId": files[evidence + "projected-source.txt"].decode().strip(),
        "sourcePatchSha256": sha(files[evidence + "source.patch"]),
        "projectionSha256": sha(files[evidence + "projection.sha256"]),
        "guestStderrSha256": sha(files["guest/stderr"]), "negativeSha256": sha(text),
        "controls": retained, "cases": cases, "mismatchedProducts": mismatch,
        **({"profile": meter(files, phase)} if phase in ("14", "16", "18", "25") else {}),
    }


if __name__ == "__main__":
    print(json.dumps({k: replay(Path(sys.argv[1]), k) for k in RUNS}, sort_keys=True, indent=2))
