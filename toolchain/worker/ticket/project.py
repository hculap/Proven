"""Install the fixed argument ticket protocol in an isolated source copy.

Run in the existing worker scratch copy after the pristine checks, without
calling the phase or cache modifiers. The normal regenerated compiler source
identifier and the original source-header checks remain mandatory. Apply the
claims projection with --ticket-v2 before building the executable.
"""

import hashlib
from pathlib import Path

HERE = Path(__file__).absolute().parent
MAIN = Path("compiler/cli/rattle/src/main.rt")
OLD = "c2fab01e080672a54ba3634a203d8919f1f95e1c693834431a3bf4bb59c11121"
ANCHOR = """    if asks_for_help(&words) {
        return print_usage();
    }

    let arguments = Arguments::parse(&words)?;
    disk::remove_old_output(arguments.output)?;"""
HANDOFF = """    if let Some((flag, rest)) = words.as_slice().split_first()
        && flag.as_str() == "--proven-session-v2"
    {
        return proven_session(rest);
    }
    if asks_for_help(&words) {
        return print_usage();
    }
    proven_step(words.as_slice())
}

#[unconfined]
fn proven_step(words: &[String]) -> Result<(), String>
    panics_only_if { AnttMayPanic }
{
    let arguments = Arguments::parse(words)?;
    disk::remove_old_output(arguments.output)?;"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def project(main):
    if digest(main) != OLD or main.count(ANCHOR.encode()) != 1:
        raise ValueError("unapproved CLI entry")
    sections = []
    for name, pin in (
        (
            "session.rt",
            "369bf4a4d9b0485643b7961557accf4127e26ff09cfff8ec3bbdb4707724297d",
        ),
        (
            "ticket.rt",
            "7965373e17225bc2a59848ebd7584280740f8440771767b8a78230e515deea6e",
        ),
    ):
        f = HERE / name
        data = f.read_bytes()
        if f.is_symlink() or digest(data) != pin:
            raise ValueError("different projection")
        sections.append(data)
    updated = main.replace(ANCHOR.encode(), HANDOFF.encode())
    result = b"\n".join([updated, *sections])
    if (
        digest(result)
        != "01675b3676a7dbf308d227424044875986c4dfabb2650050acad39748cb54c76"
    ):
        raise ValueError("different projected CLI")
    return result


if __name__ == "__main__":
    root = Path.cwd()
    marker = root.parent / ".disposable-observer"
    main = root / MAIN
    if not (
        root.name == "rattle"
        and root.parent.name == "copy"
        and marker.is_file()
        and marker.stat().st_size == 0
        and not marker.is_symlink()
        and marker.stat().st_nlink == 1
        and not (root.parent / ".git").exists()
        and not (root / ".git").exists()
        and main.resolve(strict=True) == main
        and main.is_file()
        and main.stat().st_nlink == 1
    ):
        raise ValueError("private compiler copy required")
    data = project(main.read_bytes())
    main.write_bytes(data)
    print(digest(data), MAIN)
