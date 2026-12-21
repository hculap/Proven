"""Offline R7 and R8 release-view consistency check. Never grants authority or changes a decision."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).absolute().parent))

from chain import release
from files import direct, encode, identity, inventory, pin, require
from scope import verify_denial
from views import read_view, summary


def scan(path, files_sha=None):
    root = direct(path)
    files = inventory(root)
    if files_sha is not None:
        require(identity(files) == pin(files_sha), "unrelated run ledger")
    report = read_view(root, files)
    require(report["run"]["runId"] == root.name, "wrong directory identity")
    return root, files, report


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("run", "release", "refusal"):
        mode = modes.add_parser(name)
        mode.add_argument("root", type=Path)
        if name == "run":
            mode.add_argument("--files-sha256", required=True)
            continue
        mode.add_argument("--authentication", nargs=2, metavar=("RECEIPT", "SHA256"), required=name == "release")
        mode.add_argument("--docket-sha256", required=name == "release")
        if name == "refusal":
            mode.add_argument("--parent", type=Path, required=True)
            mode.add_argument("--decision-sha256", required=True)
            mode.add_argument("--parent-files-sha256")
    return parser


def validate(args):
    root, files, report = scan(args.root, getattr(args, "files_sha256", None))
    result = {"format": "proven.external.views.v1", "check": "CONSISTENT", "issuesDecision": False,
              "mode": args.mode, "report": summary(report, files)}
    if args.mode == "run":
        require(report["run"]["scope"] in ("WORKING", "PR", "STANDALONE"), "release needs its own authority")
    elif args.mode == "release":
        result["release"] = release(root, files, report, args.authentication, args.docket_sha256)
    else:
        source, prior_files, prior = scan(args.parent, args.parent_files_sha256)
        require(not source.is_relative_to(root) and not root.is_relative_to(source), "overlapping roots")
        result["parent"] = summary(prior, prior_files)
        if args.authentication:
            require(args.docket_sha256 and not args.parent_files_sha256, "need one authenticated release parent")
            result["parentRelease"] = release(source, prior_files, prior, args.authentication, args.docket_sha256)
        else:
            require(args.parent_files_sha256 and not args.docket_sha256 and prior["run"]["scope"] == "PR",
                    "missing PR digest or native authority")
        verify_denial(root, files, report, prior, prior_files, pin(args.decision_sha256))
        result["decisionSha256"] = args.decision_sha256
    return result


def main():
    args = options().parse_args()
    try:
        result = validate(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError) as e:
        # Never echo an untrusted JSON document or the contents of a raw log.
        message = str(e) if type(e) is ValueError and str(e).isprintable() else type(e).__name__
        print("INCONSISTENT", message[:180], file=sys.stderr)
        return 1
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
