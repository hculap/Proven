"""Enter only from the operator guest after credentialed GET-only acquisition."""

import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.ci.admission import require
from toolchain.decision_ci import consumer, publication
from toolchain.decision_ci.controls import controls
from toolchain.decision_ci.identity import LOCK
from toolchain.trials.judge.records import read, sha, tree, write


def prohibit_launch(event, args):
    if event in {
        "subprocess.Popen",
        "os.exec",
        "os.posix_spawn",
        "os.system",
        "socket.connect",
    }:
        raise RuntimeError("no execution or network during consumer replay")


def inventory():
    return {
        folder.relative_to(consumer.WORK).as_posix(): tree(folder)
        for folder in (consumer.CHECKER, consumer.AREA, consumer.EVIDENCE)
    }


def run():
    os.umask(0o077)
    require(
        os.geteuid()
        and Path.cwd() == consumer.WORK
        and not os.getenv("GH_TOKEN")
        and not os.getenv("GITHUB_TOKEN")
        and os.statvfs(consumer.INPUT).f_flag & os.ST_RDONLY
        and not os.statvfs(consumer.WORK).f_flag & os.ST_RDONLY
        and [
            row.split(":")[0].strip()
            for row in Path("/proc/net/dev").read_text().splitlines()[2:]
        ]
        == ["lo"],
        "expected credential-free guest with read-only acquisition",
    )
    out = consumer.WORK / "observation"
    out.mkdir(mode=0o700)
    original = consumer.INPUT / "observed.json"
    index = read(original)
    require(
        index["checker"] == read(REPO / LOCK)
        and index["primary"]["decision"]["subject"]
        != index["negative"]["decision"]["subject"],
        "operator identity drift",
    )
    write(out / "original.json", index)
    started = time.time_ns()
    run_id = consumer.stage(index)
    sys.addaudithook(prohibit_launch)
    before = inventory()
    write(out / "before.json", before)
    initial = consumer.positive(index["primary"], run_id)
    write(out / "positive.json", initial)
    results = out / "controls"
    results.mkdir(mode=0o700)
    count = 0
    for result in controls(initial):
        write(results / (result["name"] + ".json"), result)
        count += 1
    publisher = publication.controls(index)
    write(out / "publisher.json", publisher)
    after = consumer.positive(index["primary"], run_id)
    restored = inventory()
    write(out / "after.json", restored)
    write(out / "restored.json", after)
    require(
        after == initial and restored == before and read(original) == index,
        "original or restored records differ",
    )
    summary = {
        "scope": "AG05/protected-review-replay",
        "run": run_id,
        "startedNs": started,
        "finishedNs": time.time_ns(),
        "reviewedInputsSha256": sha(original),
        "beforeAndAfterSha256": sha(out / "before.json"),
        "positiveAndRestoredSha256": sha(out / "positive.json"),
        "controls": count,
        "publisherRefusals": len(publisher["refusals"]),
        "digestExchanges": len(publisher["postCheck"]),
        "observations": tree(out),
        "statusWrite": False,
        "checkerRerun": False,
        "applicationRun": False,
    }
    write(out / "review.json", summary)
    print("restored", run_id, count, sha(out / "review.json"), flush=True)


if __name__ == "__main__":
    run()
