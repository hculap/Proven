"""Independent restore campaign identity, source materialization and handoff closure."""

from pathlib import Path
import re
import sys

HERE = Path(__file__).absolute().parent
COLD = HERE.parent / "cold_replay"
sys.path[:0] = [str(HERE), str(COLD)]
import bound
from bound import BRANCH, MIB, ORIGINAL_ZIP, REPO, RID, both, digest, fields, ident, instant, need, obj, raw, sha, wire
import origin
import replay as cold

WORKFLOW = ".github/workflows/worker-restore.yml"
WORKFLOW_SHA = "a6bc67bd25a51825fb3adf72df2e1a7f0f54a4314c4082fe9280c5e70e78d3a8"
WORKFLOW_ID = 463374870
RESOURCE = "toolchain/worker/companion/program-resources.sh"
MARKER = "toolchain/worker/companion/restore-attempt.txt"
RESTORE_INPUTS = {
    WORKFLOW: WORKFLOW_SHA,
    RESOURCE: "07819acb907593f592168d5f27e5e99f3f26a4025f2c461ecd6b66437928f9ba",
    MARKER: "cdeea3b9722d0b62892cdc81e286546fe6eb27491a3b64118d049a985ef8eb1d",
    "toolchain/iteration/appliance/lease.py": "13eea9a8ad3629b036691d09a6c57e2e8ed7360cc893d35dd834f5d4838cfd6c",
    "toolchain/iteration/appliance/handoff.py": "568e6c15ef409b70e4def1fd4ff136f57ea7869ecd1b7338cf3a938bc18a20a2",
    "toolchain/iteration/loopback/handoff_observer.py":
        "2bffd77abff34acb04bf849ece50f5a0ac4aa5bdf048523514bffa4b64a45c2f",
}
NAME = "Independently observed worker library restoration"
ROLES = {"kit": "worker-restoration-kit", "restore": "worker-restore"}
APPROVALS = ("coldPinsSha256", "coldAssessmentSha256", "authorizationSha256")
COMPANION = "toolchain/worker/companion/"
HANDOFF = "docs/evidence/iteration-worker/handoff/"
REVIEW = "toolchain/iteration/loopback/restore_review.py"
READER = ("campaign.py", "compare.py", "validation.py", "verify.sh")
STEPS = (*bound.STEPS[:8], "Restore only the separately authorized upstream actions", *bound.STEPS[10:])
LIMITS = {"kit": bound.LIMITS["kit"], "restore": bound.LIMITS["commission"]}


def pins(path, expected):
    p = obj(path, digest(expected), MIB)
    need(set(p) == {"format", "run", "job", "revision", "attempt", "workflowId",
                    *ROLES, *bound.PINS, *APPROVALS}, "different restore pins")
    fields(p, {"format": "proven.restore-replay-input.v1", "attempt": 1,
               "workflowId": WORKFLOW_ID}, "wrong profile or attempt")
    need(type(p["revision"]) is str and re.fullmatch("[0-9a-f]{40}", p["revision"])
         and p["revision"] != "0" * 40, "invalid revision")
    identities = [ident(p[k]) for k in ("run", "job", "workflowId")]
    hashes = [digest(p[k]) for k in (*bound.PINS, *APPROVALS)]
    for role, name in ROLES.items():
        item = p[role]
        need(type(item) is dict and set(item) == {"id", "name", "zipSha256", "tarSha256"}
             and item["name"] == name + "-1", "different restoration artifact")
        identities.append(ident(item["id"]))
        hashes.extend(digest(item[k]) for k in ("zipSha256", "tarSha256"))
    need(len(identities) == len(set(identities)) and len(hashes) == len(set(hashes)), "aliased identities")
    return p


def completed(p, run, jobs):
    shared = {"head_branch": BRANCH, "head_sha": p["revision"], "run_attempt": 1,
              "status": "completed", "conclusion": "success"}
    fields(run, {**shared, "id": p["run"], "name": NAME, "path": WORKFLOW,
                 "event": "push", "workflow_id": p["workflowId"]}, "wrong restoration run")
    fields(run["head_commit"], {"id": p["revision"]}, "unrelated checkout")
    for role in ("actor", "triggering_actor"):
        fields(run[role], {"login": "hculap", "id": 2321124}, "different restore actor")
    for role in ("repository", "head_repository"):
        fields(run[role], {"full_name": REPO, "id": RID}, "different restore repository")
    fields(jobs, {"total_count": 1}, "wrong number of jobs")
    need(type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1, "wrong restore job roster")
    job = jobs["jobs"][0]
    fields(job, {**shared, "id": p["job"], "name": "restore", "run_id": p["run"],
                 "workflow_name": NAME, "labels": ["ubuntu-24.04"], "runner_group_name": "GitHub Actions"},
           "different restore job")
    need(job["runner_name"] == f"GitHub Actions {ident(job['runner_id'])}", "wrong restoration runner")
    begin, end = instant(job["started_at"]), instant(job["completed_at"])
    need(instant(run["created_at"]) <= instant(run["run_started_at"]) <= begin < end
         <= instant(run["updated_at"]), "invalid restore envelope")
    steps = job["steps"]
    need(type(steps) is list and len(steps) == len(STEPS), "unexpected restore step count")
    previous = begin
    for n, label, step in zip((*range(1, 12), 22, 23), STEPS, steps, strict=True):
        fields(step, {"number": n, "name": label, "status": "completed", "conclusion": "success"},
               "unexpected or failed restoration step")
        start, stop = instant(step["started_at"]), instant(step["completed_at"])
        need(previous <= start <= stop <= end, "invalid restore step interval")
        previous = stop
    return steps


def downloads(p, records, lengths, log):
    fields(records, {"total_count": 2}, "different restoration artifact count")
    rows = records["artifacts"]
    need(type(rows) is list and len(rows) == 2 and {r["name"] for r in rows} == {p[k]["name"] for k in ROLES},
         "different restoration artifact membership")
    relation = {"id": p["run"], "repository_id": RID, "head_repository_id": RID,
                "head_branch": BRANCH, "head_sha": p["revision"]}
    receipts = []
    for role in ROLES:
        ref = p[role]
        name = ref["name"]
        length = ident(lengths[role])
        need(length <= LIMITS[role], "oversized restore archive")
        item = next(row for row in rows if row["name"] == name)
        fields(item, {"id": ref["id"], "name": name, "size_in_bytes": length, "expired": False,
                      "digest": "sha256:" + ref["zipSha256"], "workflow_run": relation}, "unrelated restore artifact")
        receipts.extend((
            f"Artifact {name} successfully finalized. Artifact ID {ref['id']}",
            f"Artifact {name} has been successfully uploaded! Final size is {length} bytes. Artifact ID is {ref['id']}",
            f"Artifact download URL: https://github.com/{REPO}/actions/runs/{p['run']}/artifacts/{ref['id']}",
        ))
    lines = [m[1].decode("utf-8") for m in re.finditer(
        rb"(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z ([^\r\n]*)\r?$", log)]
    both([s for s in lines if s.startswith(("Artifact worker-", "Artifact download URL: "))],
         receipts, "wrong restore upload receipt")
    both([s for s in lines if s.startswith("SHA256 digest of ")],
         ["SHA256 digest of downloaded artifact is " + ORIGINAL_ZIP,
          *("SHA256 digest of uploaded artifact is " + p[k]["zipSha256"] for k in ROLES)],
         "different restoration download or upload")
    both([s for s in lines if s.endswith(("  kit.tar.zst", "  iteration.tar.zst", "  iteration.sha256",
                                         "  out/iteration/cold/library.tar.zst"))],
         [p["kit"]["tarSha256"] + "  kit.tar.zst", p["restore"]["tarSha256"] + "  iteration.tar.zst",
          p["inventorySha256"] + "  iteration.sha256"], "wrong restore archive digests")
    need({s for s in lines if re.fullmatch("[0-9a-f]{40}", s)} == {p["revision"]},
         "different restore checkout")


def measurements(log, step, payload):
    """Check the exact restoration invocation and its capacity observations. No performance claim."""
    rows = [(m[1], m[2]) for m in re.finditer(
        rb"(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d{7}Z ([^\r\n]*)\r?$", log)]
    wrapper = b"bash " + RESOURCE.encode() + b" --restore"
    start, = (i for i, (_, s) in enumerate(rows) if b"bash " + RESOURCE.encode() in s)
    stop = next(i for i, (_, s) in enumerate(rows) if i > start and s.startswith(b"##[group]Run "))
    jq = (b"jq -e '.releaseCredit == false and .executed == 0 and .restored == 56' "
          b"out/iteration/evidence/restoration.json")
    script = [b"##[group]Run set -euo pipefail", b"\x1b[36;1mset -euo pipefail\x1b[0m",
              b"\x1b[36;1m" + wrapper + b"\x1b[0m", b"\x1b[36;1m" + jq + b"\x1b[0m",
              b"shell: /usr/bin/bash -e {0}", b"##[endgroup]"]
    need(start >= 2 and [s for _, s in rows[start-2:start+4]] == script, "different restoration command")
    begin, end = instant(step["started_at"]), instant(step["completed_at"])
    last = begin
    for stamp, _ in rows[start-2:stop]:
        now = instant(stamp.decode("ascii") + "Z")
        need(last <= now <= end, "resource observation outside restoration")
        last = now

    header, = (i for i, (_, s) in enumerate(rows) if s.startswith(b"Program capacity"))
    declared = re.fullmatch(rb"Program capacity, library bytes=([1-9]\d{0,10}), temporary swap GiB=([1-9]\d?)",
                            rows[header][1])
    need(start + 4 <= header < stop and declared, "missing or misplaced capacity")
    amount, added = map(int, declared.groups())
    need(type(payload) is int and 0 < payload <= amount
         and added == (amount + (1 << 30) - 1) // (1 << 30) + 1 and added <= 10,
         "different library size or swap calculation")
    memory = pressure = disks = 0
    totals, previous = set(), 0
    for i, (_, body) in enumerate(rows):
        if body.startswith(b"MemTotal:"):
            m = re.fullmatch(rb"MemTotal:(\d{1,10}) MemAvailable:(\d{1,10}) SwapTotal:(\d{1,10}) "
                             rb"SwapFree:(\d{1,10}) Dirty:(\d{1,10}) Shmem:(\d{1,10}) KiB", body)
            need(header < i < stop and m, "wrong memory observation")
            ram, available, swap, free, dirty, shared = map(int, m.groups())
            # toolchain/swap.sh supplies an eight-GiB floor. Each temporary file
            # can lose a four-KiB page to its header on the selected x64 guest.
            need(all(v == str(int(v)).encode() for v in m.groups()) and ram > 0
                 and max(available, dirty, shared) <= ram and free <= swap
                 and swap >= ((8 + added) << 20) - 8, "inconsistent memory or temporary swap")
            totals.add((ram, swap))
            memory += 1
        elif body.startswith(b"memory pressure"):
            m = re.fullmatch(rb"memory pressure full avg10=(\d{1,3}\.\d\d) avg60=(\d{1,3}\.\d\d) "
                             rb"avg300=(\d{1,3}\.\d\d) total=(\d{1,20})", body)
            need(header < i < stop and m and pressure < memory
                 and all(int(v.replace(b".", b"")) <= 10000 for v in m.groups()[:3])
                 and previous <= int(m[4]) < 2**64, "different pressure observation")
            previous = int(m[4])
            pressure += 1
        elif header < i < stop and re.fullmatch(rb" *\d{1,20}", body):
            need(disks < pressure and 0 < int(body) < 2**64 and body.strip() == str(int(body)).encode(),
                 "different free-space observation")
            disks += 1
    need(len(totals) == 1 and memory == pressure == disks and memory >= 2, "missing capacity sample")
    return amount, added, memory


def hosted(records, p):
    def metadata(k):
        return obj(records / (k + ".json"), p[k + "Sha256"], 2 * MIB)

    steps = completed(p, metadata("run"), metadata("jobs"))
    lengths = {k: bound.size(records / (name + ".zip"), LIMITS[k]) for k, name in ROLES.items()}
    downloads(p, metadata("artifacts"), lengths,
              raw(records / f"{p['job']}.log", p["jobLogSha256"], 16 * MIB))
    return steps


def distinct(p, first):
    need(first["run"] != p["run"] and first["job"] != p["job"] and first["revision"] != p["revision"]
         and first["sourcesSha256"] != p["sourcesSha256"] and first["inventorySha256"] != p["inventorySha256"]
         and p["workflowId"] != 463235009, "cold evidence reused as restoration")
    for field in ("id", "zipSha256", "tarSha256"):
        need(not {p[r][field] for r in ROLES} & {first[r][field] for r in bound.ROLES}, "repeated cold artifact")


def consecutive(prior, current):
    need(instant(prior["updated_at"]) <= instant(current["created_at"]),
         "restoration predates completed cold commission")


def handoff(operator, tracked, p, first):
    distinct(p, first)
    fields(tracked, RESTORE_INPUTS, "unreviewed restoration inputs")
    need(raw(operator / MARKER) == b"commission-restore-02\n"
         and tracked[COMPANION + "restore.py"] == cold.HELPER
         and tracked[COMPANION + "proposal.json"] == cold.PROPOSAL
         and raw(operator / COMPANION / "restore-profile.txt") == b"commission-restore-01\n"
         and raw(operator / COMPANION / "restore-trial.txt") == (p["authorizationSha256"] + "\n").encode(),
         "unreviewed workflow, helper or selector")

    def read(key):
        pin = p[key]
        path = HANDOFF + pin + ".json"
        need(tracked[path] == pin, "untracked handoff document")
        data = raw(operator / path, pin)
        row = bound.decode(data)
        need(data == wire(row), "noncanonical handoff")
        return row

    proposal, assessment = read("authorizationSha256"), read("coldAssessmentSha256")
    fields(proposal, {"format": "proven.worker-restore-authorization.v1", "mode": "restore-only",
                      "signed": False, "releaseCredit": False, "repository": REPO, "workflow": bound.WF,
                      "assessmentSha256": p["coldAssessmentSha256"]}, "wrong handoff scope")
    fields(assessment, {"format": "proven.cold-replay.v1", "result": "MATCH",
                        **{k: v for k, v in first.items() if k != "format"},
                        **{k: v for k, v in proposal.items() if k not in ("format", "assessmentSha256")}},
           "assessment does not bind proposed restoration")
    fields(proposal, {k: first[k] for k in ("run", "revision", "attempt", "cold", "commission", "inventorySha256")},
           "unrelated approved subject")
    fields(assessment["checks"], {"externalPinsSha256": p["coldPinsSha256"],
                                  "readerSha256": sha(origin.manifest({k: sha(raw(COLD / k)) for k in cold.READER}))},
           "changed cold campaign or reader")
    return proposal, assessment


def copies(operator, tracked, e, roster):
    need(raw(e / "builder/proven.sha256") == origin.manifest(tracked), "different tracked sources")
    observed = {k.removeprefix("engineering/"): v for k, v in roster.items() if k.startswith("engineering/")}
    required = {f.relative_to(operator).as_posix() for pattern in origin.INPUTS if pattern != bound.WF
                for f in operator.glob(pattern)} | {WORKFLOW}
    both(observed, {key: tracked[key] for key in required}, "different restoration engineering roster")


def failure(error):
    trace = error.__traceback__
    frames = []
    while trace:
        item = Path(trace.tb_frame.f_code.co_filename)
        if item.parent in (HERE, COLD):
            frames.append(f"{item.name}@{trace.tb_lineno}")
        trace = trace.tb_next
    return type(error).__name__ + " " + " ".join(frames)


if __name__ == "__main__":
    try:
        frozen = [HERE, COLD, Path("/records"), Path("/pins.json"), Path("/cold.json"), Path("/git/objects")]
        origin.frozen(*frozen)
        p = pins(Path("/pins.json"), sys.argv[1])
        hosted(Path("/records"), p)
        first = bound.pinned(Path("/cold.json"), p["coldPinsSha256"])
        target = Path("/stage/operator")
        tracked = origin.materialize(target, p["revision"], p["sourcesSha256"])
        handoff(target, tracked, p, first)
        print(p["coldPinsSha256"])
    except Exception as error:
        sys.exit("REFUSED before replay " + failure(error))
