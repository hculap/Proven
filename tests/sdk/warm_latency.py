"""Screen warm diagnostic timings. No release authority."""

import json
import sys
from pathlib import Path


def main(path):
    sample = json.loads(path.read_bytes())
    if sample["format"] != "proven.timing.v1":
        raise ValueError("unrecognized timing format")
    timings = sample["diagnostics"]["intervalsNs"]
    limit = 5_000_000_000
    print(f"{sample['revision']}  warm diagnostic budget {limit / 1e9:g} s")
    failed = False
    for key in ("editThroughDiagnostic", "broken-cli", "broken-mcp", "repairThroughCheck"):
        elapsed = timings[key]
        if type(elapsed) is not int or elapsed <= 0:
            raise ValueError(f"invalid duration for {key}")
        failed |= elapsed > limit
        print(f"{key}  {elapsed / 1e9:.3f} s  {'OVER' if elapsed > limit else 'within'}")
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main(Path(sys.argv[1])))
    except (IndexError, KeyError, TypeError, ValueError, OSError) as exc:
        print(f"Invalid timing evidence — {exc}", file=sys.stderr)
        sys.exit(2)
