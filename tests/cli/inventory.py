"""PRD §§07.1, 09.3, 15.1–2 and C. Cases are independent of CLI output layout."""

from itertools import pairwise

COMMANDS = ("check", "prove", "dev", "test", "mutate", "openapi", "report")
ORDER = (6, 3, 2, 4, 5)


def priority(errors):
    return next((code for code in ORDER if code in errors), 0)


def inventory():
    """Each text/JSON pair exercises both supported app selection modes."""
    result = {}

    def add(name, args, setup, errors=(), fields="reason", *, env=None, pair=False, exits=None):
        for view in ("text", "json") if pair else ("json",):
            argv = ["$launcher", *args.split()]
            if view == "json":
                argv.extend(["--app", "$app", "--json"])
            result[name + "." + view] = {
                "scenario": name,
                "setup": setup,
                "view": view,
                "argv": argv,
                "cwd": "$app" if view == "text" else "$repo",
                "envRunId": env,
                "exits": exits or [priority(errors)],
                "errors": list(errors),
                "fields": fields.split(),
            }

    for cmd in COMMANDS:
        add(cmd + ".help", cmd + " --help", "command help", fields="", pair=True)
        if cmd != "check":
            env = "$runId" if cmd in {"test", "mutate", "report"} else None
            add(cmd + ".only", cmd + " --only reserve", "unsupported prefix filter", (2,), fields="", env=env)

    # Real successes. Each workflow gets its own controller run and verified ELF.
    add("check.ok", "check", "valid draft, no verdict", fields="result", pair=True)
    add("prove.ok", "prove --strict", "full program", fields="runId elf proof", pair=True)
    add("dev.ok", "dev", "verified listener, record startup then shut down", fields="port sha256", pair=True)
    add("test.ok", "test --run-id $runId", "full tests on proved ELF", fields="result", pair=True)
    add("mutate.ok", "mutate", "passing baseline", fields="result", env="$runId", pair=True)
    add("openapi.ok", "openapi", "generate canonical file", fields="result", pair=True)
    add("report.ok", "report --strict", "complete PR profile", fields="decision", env="$runId", pair=True)

    # Separate isolated failures. In particular prove is still strict without the flag.
    add("check.invalid", "check", "invalid TOML", (2,), pair=True)
    add("prove.open", "prove", "identified open obligation", (4,), fields="goal", pair=True)
    add("dev.stale", "dev", "mismatched ELF", (3,), pair=True)
    add("test.failed", "test", "known failing test", (5,), env="$runId", pair=True)
    add("mutate.survived", "mutate", "survival control", (5,), env="$runId", pair=True)
    add("openapi.edited", "openapi --check", "changed reference", (3,), pair=True)
    add("report.mixed", "report --strict --run-id $runId", "foreign stage entry", (3,), pair=True)

    add("check.prefix", "check --only reserve", "filtered diagnostics", fields="result")
    add("check.unknown", "check", "unrecognized tool diagnostic", (6,))
    add("prove.timeout", "prove --strict", "tool timeout", (6,))
    add("mutate.unproved", "mutate", "no passing baseline", (3,), env="$runId")
    add("openapi.match", "openapi --check", "matching reference", fields="result")
    add("test.subset", "test --suite T04", "incomplete subset", fields="incomplete", env="$runId")
    add("test.foreign", "test --run-id $other", "no evidence for supplied ID", (3,))
    add("report.subset", "report --strict", "subset cannot fill full tests", (3,), env="$runId")
    add("report.working", "report --run-id $runId", "working view", fields="decision", env="$runId")
    for cmd in ("test", "report"):
        add(cmd + ".missing", cmd, "no ID supplied", exits=[2, 3])
        add(cmd + ".conflict", cmd + " --run-id $other", "two conflicting IDs", (3,), env="$runId")
    add("report.escape", "report --strict", "artifact link outside run directory", (3,), env="$runId")

    # Supply already observed errors to an isolated report fixture. Never run
    # a candidate after a static policy failure to manufacture a second error.
    for a, b in pairwise(ORDER):
        add(f"priority.{a}{b}", "report --strict", "simultaneous errors", (a, b), env="$runId")
    add("priority.all", "report --strict", "all five error classes together", ORDER, env="$runId")
    add(
        "truncation",
        "report --strict",
        "truncated upstream diagnostic stream",
        fields="",
        env="$runId",
        exits=[4, 6],
    )
    return result
