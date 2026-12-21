"""Replay both R7 supplemental observation failures. These are never PR passes."""

import argparse
import hashlib
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(HERE / "toolchain/cli/acceptance"))
import capture  # noqa: E402

READER = "f27e72c24dadf7cfc4ca95d37c748186d0cefe6cf6ac5e564ecaf499eb9c39ba"
HOSTED = "/home/runner/work/Proven/Proven/out/build/rust-build/debug/proven"
TRACES = [
    ("7e9af2838863874311ea6363dadbea131335b990c09c335189f95dc4d2839cb7", (2001, 2008)),
    ("1f86045c2771943782efbd1df45ddc90ed9574462a8c951220baff734156da16", (2899,)),
]


def verified(path, pin):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError(f"unrecognized {path.name}")
    return raw.decode("utf-8").splitlines(keepends=True)


def refuse(path):
    try:
        capture.observe(path, [], launcher=HOSTED, stage="trial")
    except ValueError as failure:
        if str(failure) == "incomplete task creation":
            return
        raise
    raise AssertionError("an incomplete process trace supplied launch counts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("timeout", type=Path)
    parser.add_argument("open_goal", type=Path)
    args = parser.parse_args()
    verified(Path(capture.__file__), READER)
    with tempfile.TemporaryDirectory() as workspace:
        positive = Path(workspace) / "complete.trace"
        launcher = f'41 execve("{HOSTED}", [], NULL) = 0\n'
        positive.write_text(launcher + "41 clone(child_stack=NULL, flags=SIGCHLD) = 72\n"
                            '72 execve("/usr/bin/true", [], NULL) = 0\n')
        count, launches = capture.observe(positive, [], launcher=HOSTED, stage="trial")
        if count != 1 or launches[-1] != {"pid": 72, "path": "/usr/bin/true"}:
            raise AssertionError("lost successful launch")
        for path, (pin, numbers) in zip((args.timeout, args.open_goal), TRACES, strict=True):
            raw = verified(path, pin)
            refuse(path.absolute())
            case = Path(workspace) / pin
            case.write_text(launcher + "".join(raw[i - 1] for i in numbers))
            refuse(case)
            print(pin, numbers, "incomplete task creation")


if __name__ == "__main__":
    main()
