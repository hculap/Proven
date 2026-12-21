"""Install timing calls in a disposable copy of the compiler driver only.

This observer uses the original versioned reader for the original compiler's
inputs. Its outputs use an explicitly incompatible format marker, may never
serve as another action's inputs, and are destroyed in the guest.
"""

import hashlib
from pathlib import Path

PROOFS = Path("compiler/cli/rattle/src/proofs.rt")
HEADER = Path("compiler/cli/src/header.rt")
START = "    let t0 = phase_now()?;\n"
TIMING = """
#[unconfined]
fn phase_now() -> Result<std::time::Instant, String> {
    std::time::Instant::try_now().map_err(|_| String::from("error: no monotonic clock"))
}

#[unconfined]
fn phase(t0: std::time::Instant, name: &str) -> Result<(), String> {
    let n = phase_now()?.duration_since(t0).as_nanos();
    disk::note(&format!("observer {name} {n}"))
}
"""


def load(path, pin):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError(f"unreviewed input {path}")
    return raw.decode()


def insert(body, anchor, code):
    if body.count(anchor) != 1:
        raise ValueError(f"unknown source layout at {anchor}")
    return body.replace(anchor, code + anchor)


def measure(raw, name, marks):
    at = raw.index("pub fn " + name + "(")
    end = raw.index("\n}\n", at)
    body = raw[at:end]
    body = insert(body, "    let (prover, known) = start(arguments)?;", START)
    for anchor, label in marks:
        body = insert(body, "    " + anchor, '    phase(t0, "' + label + '")?;\n')
    return raw[:at] + body + raw[end:]


def project(*, discard=True):
    raw = load(
        PROOFS, "545cff92ab260f45bce015d4ca0c1768df073d3b8ee8ee7819b049a431ed290b"
    )
    raw = measure(
        raw,
        "theorem",
        [
            ("let (mut session, summed)", "start"),
            ("let batches =", "open"),
            ("let mir = whole_crate", "typecheck"),
            ("let mut computed =", "bodies"),
            ("let (contracts, interfaces)", "inputs"),
            ("if !specs.is_empty()", "contracts"),
            ("let proved = prover", "own"),
            ("std::mem::forget(sources);", "theorem"),
            ("match proved?", "write"),
        ],
    )
    raw = measure(
        raw,
        "verdict",
        [
            ("let (theorems, proved, ids)", "start"),
            ("let verdict = prover", "inputs"),
            ("crate::assembly::check_references", "program"),
            ("let written = if arguments.writes_mir", "axioms"),
            ("if let Err(message) = written", "executable"),
        ],
    )
    PROOFS.write_text(raw + TIMING)
    if not discard:
        return
    header = load(
        HEADER, "87dca7cea1aa0fb316e7ac0bd6a9f6b9e5d61c2a7a019f2181c069a6886483a4"
    )
    marker = "compiler: SOURCE_HASH,"
    if header.count(marker) != 1:
        raise ValueError("unrecognized encoding")
    HEADER.write_text(
        header.replace(marker, 'compiler: b"proven-observer-discard-v1",')
    )


if __name__ == "__main__":
    if not Path("../.disposable-observer").is_file() or Path("../.git").exists():
        raise SystemExit("observer requires a separate source projection")
    project()
