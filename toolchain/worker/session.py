"""Add a bounded single-role command loop to the separately built Rattle CLI."""

from pathlib import Path

MAIN = Path("compiler/cli/rattle/src/main.rt")
ANCHOR = """    if asks_for_help(&words) {
        return print_usage();
    }

    let arguments = Arguments::parse(&words)?;
    disk::remove_old_output(arguments.output)?;"""
HANDOFF = """    if let Some((flag, rest)) = words.as_slice().split_first()
        && flag.as_str() == "--proven-session-v1"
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


def project(main, extension):
    import hashlib

    if (
        hashlib.sha256(main).hexdigest()
        != "c2fab01e080672a54ba3634a203d8919f1f95e1c693834431a3bf4bb59c11121"
        or main.count(ANCHOR.encode()) != 1
        or not extension.startswith(b"// Optional, single-role worker mode")
    ):
        raise ValueError("unapproved compiler entry point")
    return main.replace(ANCHOR.encode(), HANDOFF.encode()) + b"\n" + extension


if __name__ == "__main__":
    if not Path("../.disposable-observer").is_file() or Path("../.git").exists():
        raise ValueError("requires private projection")
    MAIN.write_bytes(
        project(MAIN.read_bytes(), Path(__file__).with_suffix(".rt").read_bytes())
    )
