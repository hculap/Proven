"""External latency windows. No launch, verification, release or authority code."""

from probes import require
from subjects import checksum, encode, token

VIEWS = ("baseline", "edited", "broken", "repair")
SUITES = {
    "endpoint": ("LAT01", "dev", 3_000_000_000),
    "domain": ("LAT02", "dev", 10_000_000_000),
    "prove": ("LAT03", "prove", 10_000_000_000),
    "build": ("LAT04", "build", 10_000_000_000),
    "background": ("LAT04", "prove", 10_000_000_000),
}


def outcome(suite, view):
    if view == "broken":
        if suite in ("endpoint", "domain"):
            return "RELOAD_FAILED"
        return "FAILED" if suite == "background" else "REJECTED"
    if suite in ("endpoint", "domain"):
        return "STARTING" if view == "baseline" else "RELOADED"
    return "PROVED"


def window(suite, view, start, stop, result, job, elf, pid, previous):
    """Cold is recorded separately. Equality at either ceiling fails."""
    criterion, command, limit = SUITES[suite]
    require(
        view == VIEWS[len(previous)]
        and all(type(n) is int and n > 0 for n in (start, stop))
        and stop > start
        and all(r["stopNs"] <= start for r in previous)
        and all(r["runId"] != token(job) for r in previous)
        and result == outcome(suite, view),
        "repeated, overlapping or incomplete latency result",
    )
    prior = [r for r in previous if r["elfSha256"]]
    if view == "broken":
        require(elf is None and pid is None, "rejected edit reused a publication")
    else:
        checksum(elf)
        require(
            not prior or elf != prior[-1]["elfSha256"],
            "observable edit did not replace the previous binary",
        )
        if command == "dev":
            require(
                type(pid) is int
                and pid > 1
                and all(r["servicePid"] != pid for r in prior),
                "service process not replaced",
            )
        else:
            require(pid is None, "unexpected listener on strict invocation")
    warm = view != "baseline"
    return {
        "criterion": criterion,
        "suite": suite,
        "view": view,
        "warm": warm,
        "startNs": start,
        "stopNs": stop,
        "elapsedNs": stop - start,
        "ceilingExclusiveNs": limit if warm else None,
        "missed": warm and stop - start >= limit,
        "result": result,
        "runId": token(job),
        "elfSha256": elf,
        "servicePid": pid,
    }


def missed(suite, windows):
    """Recompute all four decisions, including the negative, from clock bounds."""
    require(len(windows) == 4, "incomplete iteration")
    for pos, item in enumerate(windows):
        expected = window(
            suite,
            item["view"],
            item["startNs"],
            item["stopNs"],
            item["result"],
            item["runId"],
            item["elfSha256"],
            item["servicePid"],
            windows[:pos],
        )
        require(encode(item) == encode(expected), "altered window")
    return [r["view"] for r in windows if r["missed"]]


def uncertainty(measured, before):
    require(
        type(before) is int and 0 < before <= measured["startNs"],
        "invalid commit start",
    )
    upper = measured["stopNs"] - before
    return {
        "view": measured["view"],
        "upperNs": upper,
        "commitNs": measured["startNs"] - before,
        "ambiguous": measured["warm"]
        and not measured["missed"]
        and upper >= measured["ceilingExclusiveNs"],
    }
