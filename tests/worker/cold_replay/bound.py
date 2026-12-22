"""Independent, explicit campaign pins and the hosted workflow envelope."""

from datetime import datetime
import hashlib
import json
import re
import stat

MIB = 1 << 20
BRANCH = "feat/proven-native"
REPO = "hculap/Proven"
RID = 1503483368
WF = ".github/workflows/worker-commission.yml"
WORKFLOW = "Unsigned worker commissioning"
REVISION = "f4141c99d6da3134025b87488465a64ce53b9727"
SOURCES = "0709082675d645a7bb5330932a42ba9756fb3f0f81802cc04cb9cdf0a54804bf"
WORKFLOW_SHA = "5f2f87bfc4b7fca5d3c975d597ed5eb3b64aa927e819488d1bb8b5f6ea115229"
RESOURCE = "toolchain/worker/companion/cold-resources.sh"
RESOURCE_SHA = "463ca8d35bab780dc00261e960f8dfccd76256512c6e44cbe4adcbdf3a9f2792"
ATTEMPT = "toolchain/worker/companion/attempt.txt"
ATTEMPT_SHA = "e4f54216973f5a38e1e5e821440d29e7f8803c649e99cd634a64c93516f312da"
ORIGINAL_ZIP = "a4bfc440e443ef139fb6a2b6dfba8adc956ee385388229ef51cc15589fb15f6d"
ROLES = ("kit", "cold", "commission")
LIMITS = {"commission": 512 * MIB, "kit": 128 * MIB, "cold": 8192 * MIB}
PINS = ("sourcesSha256", "inventorySha256", "runSha256", "jobsSha256",
        "artifactsSha256", "jobLogSha256")
CHECKOUT = "Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
STEPS = (
    "Set up job", CHECKOUT,
    "Identify the controller and verify the installed SDK source run",
    "Import two independent static clients and separately pinned compiler",
    "Run actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "Check the entire original package and prepare an isolated builder",
    "Seal a separate offline SDK and compile the exact operator and CLI",
    "Retain the exact commissioned operator bytes separately",
    "Execute only the cold upstream rules in a second isolated guest",
    "Keep the unapproved cache separate from the SDK and the audit log",
    "Preserve original records, diagnostics and measured inputs",
    "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "Post " + CHECKOUT, "Complete job",
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def both(actual, expected, what):
    need(wire(actual) == wire(expected), what)


def fields(actual, expected, what):
    need(type(actual) is dict and expected.keys() <= actual.keys(), what)
    both({k: actual[k] for k in expected}, expected, what)


def wire(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode() + b"\n"


def decode(data):
    def unique(items):
        need(len(dict(items)) == len(items), "duplicate JSON key")
        return dict(items)

    def reject(_):
        raise ValueError("nonfinite JSON value")

    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
    need(type(value) is dict, "expected object")
    wire(value)
    return value


def size(path, limit):
    meta = path.lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and path.resolve(strict=True) == path
         and 0 <= meta.st_size <= limit, "indirect or oversized input")
    return meta.st_size


def raw(path, pin=None, limit=64 * MIB):
    length = size(path, limit)
    data = path.read_bytes()
    need(len(data) == length and (pin is None or sha(data) == pin), "changed input")
    return data


def obj(path, pin=None, limit=64 * MIB):
    return decode(raw(path, pin, limit))


def ident(n):
    need(type(n) is int and 0 < n < 2**53, "invalid identifier")
    return n


def digest(value):
    need(type(value) is str and re.fullmatch("[a-f0-9]{64}", value)
         and value not in ("0" * 64, sha(b"")), "invalid digest")
    return value


def subject(p):
    need(set(p) == {"format", "run", "revision", "attempt", "job", *ROLES, *PINS}, "campaign schema")
    fields(p, {"format": "proven.cold-replay-input.v1", "attempt": 1}, "different campaign")
    need(type(p["revision"]) is str and re.fullmatch("[a-f0-9]{40}", p["revision"])
         and p["revision"] != "0" * 40, "invalid controller")
    ids = [ident(p["run"]), ident(p["job"])]
    hashes = [digest(p[k]) for k in PINS]
    for role in ROLES:
        a = p[role]
        need(type(a) is dict and set(a) == {"id", "name", "zipSha256", "tarSha256"}
             and a["name"] == f"worker-{role}-1", "wrong artifact selector")
        ids.append(ident(a["id"]))
        hashes.extend(digest(a[k]) for k in ("zipSha256", "tarSha256"))
    need(len(set(ids)) == len(ids) and len(set(hashes)) == len(hashes), "reused campaign identity")
    return p


def pinned(path, expected):
    p = subject(obj(path, digest(expected), MIB))
    fields(p, {"revision": REVISION, "sourcesSha256": SOURCES}, "unreviewed cold source")
    return p


def instant(value):
    need(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value),
         "wrong hosted timestamp")
    return datetime.fromisoformat(value)


def completed(p, run, jobs):
    shared = {"head_branch": BRANCH, "head_sha": p["revision"], "run_attempt": 1,
              "status": "completed", "conclusion": "success"}
    fields(run, {**shared, "id": p["run"], "name": WORKFLOW, "path": WF,
                 "event": "push", "workflow_id": 463235009}, "different or unsuccessful run")
    fields(run["head_commit"], {"id": p["revision"]}, "wrong checkout")
    for item in ("repository", "head_repository"):
        fields(run[item], {"id": RID, "full_name": REPO}, "different repository")
    for actor in ("actor", "triggering_actor"):
        fields(run[actor], {"login": "hculap", "id": 2321124}, "different operator")
    fields(jobs, {"total_count": 1}, "unexpected job count")
    need(type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1, "wrong jobs")
    job = jobs["jobs"][0]
    fields(job, {**shared, "id": p["job"], "run_id": p["run"], "name": "commission",
                 "labels": ["ubuntu-24.04"], "workflow_name": WORKFLOW,
                 "runner_group_name": "GitHub Actions"}, "different or unsuccessful job")
    need(job["runner_name"] == f"GitHub Actions {ident(job['runner_id'])}", "wrong runner")
    begin, end = instant(job["started_at"]), instant(job["completed_at"])
    need(instant(run["created_at"]) <= instant(run["run_started_at"]) <= begin < end
         <= instant(run["updated_at"]), "invalid run order")
    previous = begin
    steps = job["steps"]
    need(type(steps) is list and len(steps) == len(STEPS), "wrong step count")
    for n, label, step in zip((*range(1, 13), 24, 25), STEPS, steps, strict=True):
        fields(step, {"number": n, "name": label, "status": "completed", "conclusion": "success"},
               "skipped, changed or unsuccessful step")
        start, stop = instant(step["started_at"]), instant(step["completed_at"])
        need(previous <= start <= stop <= end, "wrong job step order")
        previous = stop
    return steps


def artifact_rows(p, items, lengths):
    fields(items, {"total_count": 3}, "wrong artifact count")
    rows = items["artifacts"]
    need(type(rows) is list and len(rows) == 3 and {row["name"] for row in rows}
         == {p[k]["name"] for k in ROLES}, "foreign, missing or repeated artifact")
    relation = {"id": p["run"], "repository_id": RID, "head_repository_id": RID,
                "head_branch": BRANCH, "head_sha": p["revision"]}
    for role in ROLES:
        ref = p[role]
        length = ident(lengths[role])
        need(length <= LIMITS[role], "oversized artifact")
        item = next(r for r in rows if r["name"] == ref["name"])
        fields(item, {"id": ref["id"], "name": ref["name"], "expired": False,
                      "size_in_bytes": length, "digest": "sha256:" + ref["zipSha256"],
                      "workflow_run": relation}, "unrelated or expired artifact")


def transcript(p, log, lengths):
    """Match only the authenticated command outputs. Never echo log text."""
    names = ("kit.tar.zst", "out/iteration/cold/library.tar.zst", "iteration.tar.zst", "iteration.sha256")
    outputs = [*(p[k]["tarSha256"] for k in ROLES), p["inventorySha256"]]
    lines = [m[1].decode("utf-8") for m in re.finditer(
        rb"(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z ([^\r\n]*)\r?$", log)]
    both([s for s in lines if s.endswith(tuple("  " + name for name in names))],
         [f"{d}  {n}" for d, n in zip(outputs, names, strict=True)], "different archive digest output")
    both([s for s in lines if s.startswith("SHA256 digest of ")],
         ["SHA256 digest of downloaded artifact is " + ORIGINAL_ZIP,
          *("SHA256 digest of uploaded artifact is " + p[k]["zipSha256"] for k in ROLES)],
         "different download or upload")
    expected = []
    for k in ROLES:
        ref = p[k]
        expected.extend((
            f"Artifact {ref['name']} successfully finalized. Artifact ID {ref['id']}",
            f"Artifact {ref['name']} has been successfully uploaded! Final size is {lengths[k]} bytes. "
            f"Artifact ID is {ref['id']}",
            f"Artifact download URL: https://github.com/{REPO}/actions/runs/{p['run']}/artifacts/{ref['id']}",
        ))
    both([s for s in lines if s.startswith(("Artifact worker-", "Artifact download URL: "))],
         expected, "different artifact receipt")
    revisions = [s for s in lines if re.fullmatch("[a-f0-9]{40}", s)]
    need(revisions and set(revisions) == {p["revision"]}, "different checkout output")


def measurements(p, log, step):
    """Match the wrapper invocation and retained system counters within step nine."""
    rows = [(m[1], m[2]) for m in re.finditer(
        rb"(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d{7}Z ([^\r\n]*)\r?$", log)]
    wrapper = b"bash " + RESOURCE.encode()
    start, = (i for i, (_, body) in enumerate(rows) if wrapper in body)
    path = b"out/iteration/cold/library.tar.zst"
    stop, = (i for i, (_, body) in enumerate(rows)
             if body == p["cold"]["tarSha256"].encode() + b"  " + path)
    need(2 <= start and start + 5 < stop, "different cold command sequence")
    script = [b"##[group]Run set -euo pipefail", b"\x1b[36;1mset -euo pipefail\x1b[0m",
              b"\x1b[36;1m" + wrapper + b"\x1b[0m", b"\x1b[36;1msha256sum " + path + b"\x1b[0m",
              b"shell: /usr/bin/bash -e {0}", b"##[endgroup]"]
    need([b for _, b in rows[start-2:start+4]] == script, "different step-nine command")
    begin, end = instant(step["started_at"]), instant(step["completed_at"])
    last = begin
    for stamp, _ in rows[start-2:stop+1]:
        now = instant(stamp.decode("ascii") + "Z")
        need(last <= now <= end, "resource record outside cold step")
        last = now

    header, = (i for i, (_, body) in enumerate(rows) if body.startswith(b"Commission memory"))
    declared = re.fullmatch(rb"Commission memory, SDK bytes=([1-9]\d{0,10}), temporary swap GiB=([1-9]\d?)",
                            rows[header][1])
    need(start + 4 <= header < stop and declared, "missing or misplaced memory record")
    amount, added = map(int, declared.groups())
    need(added == (amount + (1 << 30) - 1) // (1 << 30) + 2 and added <= 16,
         "different temporary swap calculation")
    memory = pressure = disks = 0
    totals, previous = set(), 0
    for i, (_, body) in enumerate(rows):
        if body.startswith(b"MemTotal:"):
            m = re.fullmatch(rb"MemTotal:(\d{1,10}) MemAvailable:(\d{1,10}) SwapTotal:(\d{1,10}) "
                             rb"SwapFree:(\d{1,10}) Dirty:(\d{1,10}) Shmem:(\d{1,10}) KiB", body)
            need(header < i < stop and m, "wrong memory observation")
            ram, available, swap, free, dirty, shared = map(int, m.groups())
            # The earlier toolchain/swap.sh supplies an eight-GiB floor. Each new swap
            # file can withhold one four-KiB page for its header on the selected x64 guest.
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
    need(len(totals) == 1 and memory == pressure == disks and memory >= 3, "missing resource sample")
    return amount, added, memory


def hosted(records, p):
    def metadata(k):
        return obj(records / (k + ".json"), p[k + "Sha256"], 2 * MIB)

    steps = completed(p, metadata("run"), metadata("jobs"))
    lengths = {k: size(records / f"worker-{k}.zip", LIMITS[k]) for k in ROLES}
    artifact_rows(p, metadata("artifacts"), lengths)
    log = raw(records / f"{p['job']}.log", p["jobLogSha256"], 16 * MIB)
    transcript(p, log, lengths)
    measurements(p, log, steps[8])
    return steps
