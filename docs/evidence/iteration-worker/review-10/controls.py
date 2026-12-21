"""Independent consistency controls, using altered in-memory copies after archive authentication."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.resolve()))
import check as c


def main(base):
    key = "phases/50885971041"
    meta = (c.HERE / "captures.json").read_bytes()
    c.must(c.sha(meta) == c.PINS, "pins")
    files, receipt = c.get(base / key, key, c.parse(meta)[key])
    rows = [c.actions(files, n, receipt["driver"]) for n in ("production", "independent")]
    positive = c.compare_controls(key, files, rows)[0]
    rejected = {}

    def changed(label, name, path, value):
        copy = dict(files)
        name = "result/" + name
        if path:
            data = c.parse(files[name])
            part = data
            for k in path[:-1]:
                part = part[k]
            if value is None:
                del part[path[-1]]
            else:
                part[path[-1]] = value
            copy[name] = json.dumps(data).encode()
        elif value is None:
            del copy[name]
        else:
            copy[name] = value
        try:
            c.compare_controls(key, copy, rows)
        except (ValueError, KeyError) as e:
            rejected[label] = str(e.args[0][0] if isinstance(e, ValueError) else "missing member")
        else:
            raise ValueError(label)

    other = "1" * 64
    changed("cross-role", "change-theorem/session.json", ["job"], "2-tests")
    changed("pid", "repair-verdict/session.json", ["before", "pid"], 1)
    changed("worker-age", "repeat-tests/session.json", ["before", "start"], 0)
    changed("stdout", "baseline-verdict/stdout", None, b"")
    changed("stderr", "sessions/1-theorem/stderr", None, b"")
    changed("request", "change-tests/session.json", ["request"], "01")
    changed("image", "sessions/5-tests/inputs.json", ["sha256"], other)
    changed("accepted-broken", "broken-theorem/session.json", ["exit"], 0)
    changed("mixed-ELF", "repeat.outputs.json", ["files", "hello"], other)
    changed("broken-publish", "broken.outputs.json", ["files", "hello"], other)
    changed("pin", "change.inputs.json", ["source", "src/main.rt"], other)
    changed("prior-generation", "change.inputs.json", ["caches", "theorem"], {})
    changed("coverage", "change.outputs.json", ["files", "hello.verdict.cache/judged"], None)
    changed("retained-only", "repair.outputs.json", ["files", "hello.verdict.cache/judged"], other)
    changed("negative", "negative-expired.json", ["exit"], 0)
    changed("order", "change-publish/command.json", ["argv", 4], "/work/roles/active/hello")
    changed("hidden-consumer", "change-theorem/command.json", None, b"{}")
    changed("missing-record", "baseline.comparisons.json", None, None)
    changed("false-release", "change.outputs.json", ["releaseCredit"], True)
    c.must(c.compare_controls(key, files, rows)[0] == positive, "control modified positive")
    print(
        json.dumps(
            {"unchanged": c.pin(positive), "count": len(rejected), "denied": rejected},
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
