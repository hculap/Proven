"""Neutral general-v1 signed path regression for the developer theorem trial.

Run on reviewed sources only, with an empty scratch parent and the verified
trial dependencies described in toolchain/dev-rattle.md. The cargo export
test requires its destination to be absent.

    python3 -IB tests/evidence/signed_path.py project "$work/project"
    PROVEN_G7_PROJECT="$work/project" PROVEN_G7_POLICY="$work/project" \
      PROVEN_G7_NATIVE=1 PROVEN_G7_OUTPUT="$work/generated" \
      cargo test --manifest-path tools/proven/Cargo.toml --offline --locked \
      --lib generation::generality::tests::export -- --ignored --exact
    python3 -IB tests/evidence/signed_path.py unit "$work/generated/app" "$work/unit" --whole-path
    python3 -IB toolchain/dev-rattle.py trial "$work/unit" --name echo

The probe clauses below independently state expected results. The verifier
checks the generated total functions, contracts, proof modules and probes.
Use --whole-path to add the closed AnTT cases for the two original path
segments. Omit it to diagnose the signed primitives in isolation. The HTTP
loop and byte parsers are outside this single-crate trial. Staging alone
cannot verify an obligation or produce a release verdict.
"""

import argparse
import hashlib
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def copy(source, output):
    if source.is_symlink() or any(p.is_symlink() for p in source.rglob("*")):
        raise ValueError("use only direct files from the reviewed fixture")
    shutil.copytree(source, output)


def project(output):
    """Use two different widths in a path order different from field order."""
    copy(ROOT / "examples/echo", output)
    for file, before, after in (
        (
            "api.toml",
            'post = "/echo"',
            'post = "/echo/{wide}/pair/{small}"\npath = { wide = "i64", small = "i32" }',
        ),
        (
            "specs/Witnesses.antt",
            "sample = record { r =",
            "sample = record { small = pos 0; wide = pos 0; r =",
        ),
        ("tests/caller.rt", "Args_echo { r:", "Args_echo { small: 0, wide: 0, r:"),
    ):
        path = output / file
        original = path.read_text()
        if original.count(before) != 1:
            raise ValueError(f"unexpected echo fixture in {file}")
        path.write_text(original.replace(before, after))


def probes():
    clauses = []
    calls = []
    for width in (32, 64):
        limit = 1 << (width - 1)
        for label, number, spelling, result in (
            ("reject_negative_zero", 0, "-0", False),
            ("accept_zero", 0, "0", True),
            ("accept_negative", -8, "-8", True),
            ("accept_positive", 11, "11", True),
            ("reject_sign_substitution", -8, "8", False),
            ("reject_value_substitution", 11, "12", False),
            ("reject_leading_zero", 11, "011", False),
            ("reject_plus", 0, "+0", False),
            ("accept_minimum", -limit, str(-limit), True),
            ("accept_maximum", limit - 1, str(limit - 1), True),
        ):
            name = f"probe_{width}_{label}"
            word = ", ".join(str(c) for c in spelling.encode("ascii"))
            clauses.append(
                f"""
#[total]
fn {name}() -> bool
    ensures {{ result ≡ {str(result).lower()} }}
{{
    proven_signed_{width}({number}, &[{word}])
}}
"""
            )
            calls.append(f"    let _ = {name}();")
    return "".join(clauses) + """
#[total]
fn main() {
    let _state = proven_initial();
""" + "\n".join(calls) + "\n}\n"


def unit(source, output, whole_path):
    copy(source, output)
    main = output / "src/main.rt"
    typed, tail = main.read_text().split("#[cfg(test)]\nmod witnesses;", 1)
    args = re.findall(r"#\[derive\(Drop\)\]\npub struct Args_echo \{[^}]*\}", tail)
    if (
        len(args) != 1
        or "pub small: i32," not in args[0]
        or "pub wide: i64," not in args[0]
        or "pub fn proven_dispatch" not in typed
        or "if !proven_capture_echo_0(segments, &c)" not in typed
    ):
        raise ValueError("incomplete signed path fixture")
    main.write_text(typed + "\n" + args[0] + probes())
    inv = output / "proofs/Invariants.antt"
    original = inv.read_text()
    inv.write_text(original[: original.index("abbrev pub main {")])
    if whole_path:
        controls = Path(__file__).with_suffix(".antt").read_text()
        with (output / "specs/Lib.antt").open("a") as file:
            file.write("\n" + controls)
    print("Unchanged generated total code SHA-256", hashlib.sha256(typed.encode()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="step", required=True)
    sub.add_parser("project").add_argument("output", type=Path)
    trial = sub.add_parser("unit")
    trial.add_argument("source", type=Path)
    trial.add_argument("output", type=Path)
    trial.add_argument("--whole-path", action="store_true")
    cmd = parser.parse_args()
    if cmd.step == "unit":
        unit(cmd.source, cmd.output, cmd.whole_path)
    else:
        project(cmd.output)
