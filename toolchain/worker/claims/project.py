"""One current-request ID log per quiescent resident proof step.

Run after the pinned interior and session projections, before hashing
the projected compiler and rebuilding base and all dependencies.
"""

import sys
from hashlib import sha256
from pathlib import Path

BASE = Path("compiler/base/src")
CLI = Path("compiler/cli/rattle/src")
LOG = BASE / "item/claims.rt"
PROOFS = CLI / "proofs.rt"
MAIN = CLI / "main.rt"
BEFORE = {
    LOG: "bb08beb59081072525969c761dbdb2ab3b1be028adf24b5174b52136fd17374d",
    BASE / "item.rt": "b3c2623ce320d5b075a52854412aea4a523bc8aae9621321aefdc8e317dace76",
    BASE / "lib.rt": "d4fa9645869d56022e161ee9e306fcaf0ea9e793d3609b580ff74079aea575f5",
    PROOFS: "c5052055c92cb2ee588173c2ead49383f74a10ea88e6a9175058a1f0c680657e",
    MAIN: "a796029915222fe248f921250e1dcd9dd79fdb2b43a7735581b0ddc1fb49aeee",
}

FRESH = """
/// A separate command in an isolated proof process. No earlier step may
/// still be making ids and its claims must have reached the collision check.
/// Only the worker loop calls this, at precisely the normal start_claims site.
pub fn start_ticket_claims(ticket: u8) -> bool {
    if ticket == 0 || ticket > 8 {
        return false;
    }
    if ticket == 1 {
        if LOG.get().is_some() {
            return false;
        }
        start_claims();
    }
    let Some(log) = LOG.get() else {
        return false;
    };
    let previous = log.ticket.load(Acquire);
    if previous.saturating_add(1) != ticket as usize || log.read_ticket.load(Acquire) != previous {
        return false;
    }
    if ticket > 1 {
        let Some(written) = log.words.get(..log.len.load(Relaxed)) else {
            return false;
        };
        // Reset the duplicate index too. Leaving even one old offset
        // live could suppress the first claim for an id in the new step.
        for slot in log.starts.as_slice() {
            slot.store(NO_START, Relaxed);
        }
        for word in written {
            word.store(0, Relaxed);
        }
        log.len.store(0, Release);
    }
    log.ticket.store(ticket as usize, Release);
    true
}
"""

START = """    if ticket == 0 {
        base::start_claims();
    } else if !base::start_ticket_claims(ticket) {
        return Err(String::from("error: invalid proof claim boundary"));
    }"""

FINISH = """        Step::{variant} => {{
            let outcome = proofs::{function}(&arguments, &pool, ticket);
            if ticket != 0 {{
                // Drop and join all earlier pool workers before the next
                // ticket. With only one thread there is no helper to join.
                pool.set_brief(false);
                pool.end(started);
            }}
            outcome
        }}"""


def regular(path):
    return path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1


def project(*, activation=False):
    here = Path.cwd()
    root = here.parent
    marker = root / ".disposable-observer"
    if (
        here.name != "rattle"
        or root.name != "copy"
        or not regular(marker)
        or marker.stat().st_size
        or any((site / ".git").exists() for site in [here, root])
    ):
        raise ValueError("use only isolated projection")

    before = dict(BEFORE)
    if activation:
        # A separate service derives its cwd from the sandbox id. Start
        # from uninstrumented proofs and the private v2 entry point.
        before[PROOFS] = "545cff92ab260f45bce015d4ca0c1768df073d3b8ee8ee7819b049a431ed290b"
        before[MAIN] = "01675b3676a7dbf308d227424044875986c4dfabb2650050acad39748cb54c76"
    sources = {}
    for location, digest in before.items():
        path = here / location
        if not regular(path):
            raise ValueError("indirect source")
        data = path.read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"unreviewed or previously projected {location}")
        sources[location] = data.decode()

    def patch(file, original, new):
        if sources[file].count(original) != 1:
            raise ValueError(f"unexpected anchor in {file}")
        sources[file] = sources[file].replace(original, new)

    patch(
        LOG,
        "struct Log {\n",
        "struct Log {\n    ticket: AtomicUsize,\n    read_ticket: AtomicUsize,\n",
    )
    patch(
        LOG,
        "Log { words, len, starts }",
        "Log { words, len, starts, ticket: AtomicUsize::new(0), read_ticket: AtomicUsize::new(0) }",
    )
    patch(
        LOG,
        "    Ok(all)\n}",
        "    log.read_ticket.store(log.ticket.load(Acquire), Release);\n    Ok(all)\n}",
    )
    sources[LOG] += FRESH
    for where in (BASE / "item.rt", BASE / "lib.rt"):
        patch(where, ", start_claims};", ", start_claims, start_ticket_claims};")
    patch(MAIN, "    proven_step(words.as_slice())", "    proven_step(words.as_slice(), 0)")
    patch(MAIN, "fn proven_step(words: &[String])", "fn proven_step(words: &[String], ticket: u8)")
    if activation:
        patch(MAIN, "        let result = proven_step(words);",
              "        let result = proven_step(words, ticket);")
    else:
        patch(MAIN, "        proven_step(words)?;", "        proven_step(words, ticket)?;")
    # Keep the ordinary path exactly once for each step. The session flag
    # already excludes trial, unproved, conditional, and other kinds.
    for variant in ("Theorem", "Verdict"):
        function = variant.lower()
        patch(
            MAIN,
            f"        Step::{variant} => proofs::{function}(&arguments, &pool),",
            FINISH.format(variant=variant, function=function),
        )
        old = f"pub fn {function}(arguments: &Arguments<'_>, pool: &Pool)"
        patch(PROOFS, old, old[:-1] + ", ticket: u8)")
        pos = sources[PROOFS].index(f"pub fn {function}(")
        end = sources[PROOFS].index("\n}\n", pos)
        part = sources[PROOFS][pos:end]
        anchor = "let (prover, known) = start(arguments)?;"
        if part.count(anchor) != 1:
            raise ValueError("proof entry changed")
        patch(
            PROOFS,
            part,
            part.replace(anchor, "let (prover, known) = start_with_ticket(arguments, ticket)?;"),
        )
    anchor = """    base::start_claims();"""
    patch(
        PROOFS,
        anchor,
        """    start_with_ticket(arguments, 0)
}

#[unconfined]
fn start_with_ticket(arguments: &Arguments<'_>, ticket: u8) -> Result<(Prover, KnownLogic), String>
    panics_only_if { AnttMayPanic }
{
"""
        + START,
    )

    for location, text in sources.items():
        (here / location).write_text(text)
        print(sha256(text.encode()).hexdigest(), location)


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--ticket-v2"]):
        raise ValueError("unexpected projection")
    project(activation=bool(sys.argv[1:]))
