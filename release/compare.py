"""Compare two independently authenticated, same-version build captures.

The external controller establishes source and checkout independence and
supplies the normalized N01 views. This tool verifies referenced bytes.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

FIELDS = {"manifest", "archive", "sbom", "ir", "openapi", "claims", "decision", "verdict", "published"}


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing direct file {path}")
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def reference(root, row):
    file = root
    for part in row["file"].split("/"):
        if part in {"", ".", ".."}:
            raise ValueError("invalid evidence path")
        file /= part
        if file.is_symlink():
            raise ValueError(f"indirect evidence path {file}")
    if digest(file) != row["sha256"]:
        raise ValueError(f"changed evidence {file}")
    return file


def capture(index):
    record = json.loads(index.read_bytes())
    if not record["runId"] or set(record["files"]) != FIELDS:
        raise ValueError(f"incomplete build index {index}")
    files = {k: reference(index.parent, v) for k, v in record["files"].items()}
    hashes = {k: v["sha256"] for k, v in record["files"].items()}
    release = json.loads(files["manifest"].read_bytes())
    if release["format"] != "proven.release.v1" or release["source"]["revision"] != record["sourceRevision"]:
        raise ValueError("unrelated release")
    for item in ["archive", "sbom"]:
        if release[item]["sha256"] != hashes[item] or files[item].stat().st_size != release[item]["bytes"]:
            raise ValueError(f"unbound {item}")
    if hashes["published"] != hashes["verdict"]:
        raise ValueError("publication differs from verdict")
    result = {
        "runId": record["runId"],
        "indexSha256": digest(index),
        "source": release["source"],
        "hashes": hashes,
        "cliSha256": release["cliSha256"],
        "compilerSha256": release["origin"]["compilerSha256"],
    }
    return result, release


def compare(first, second, difference):
    a, left = capture(first)
    b, right = capture(second)
    if a["runId"] == b["runId"] or first.resolve().parent == second.resolve().parent:
        raise ValueError("need independently captured builds")
    errors = [
        k
        for k in ("ir", "openapi", "claims", "decision", "archive", "sbom")
        if a["hashes"][k] != b["hashes"][k]
    ]
    # Run attribution may vary on separate jobs. Keep both full descriptions.
    for release in (left, right):
        release["source"] = {k: v for k, v in release["source"].items() if k not in {"run", "attempt"}}
    errors.extend(f"manifest.{k}" for k in sorted(left.keys() | right.keys()) if left.get(k) != right.get(k))
    explanation = None
    if a["hashes"]["published"] != b["hashes"]["published"]:
        if difference is None:
            errors.append("unexplained application ELF")
        else:
            review = json.loads(difference.read_bytes())
            if (
                review["indices"] != [a["indexSha256"], b["indexSha256"]]
                or not review["reason"].strip()
                or not review["reviewer"].strip()
            ):
                raise ValueError("unbound application ELF explanation")
            reference(difference.parent, review["evidence"])
            explanation = {**review, "recordSha256": digest(difference)}
    return {
        "first": a,
        "second": b,
        "differencesRequiringReview": errors,
        "applicationElfExplanation": explanation,
        "manifestAttribution": "Build run and attempt are independently recorded and can differ.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("first", "second", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--application-elf-explanation", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.first, args.second, args.application_elf_explanation)
        with args.output.open("x") as file:
            print(json.dumps(result, indent=2, sort_keys=True), file=file)
        return 3 if result["differencesRequiringReview"] else 0
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        print(f"Comparison incomplete. {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
