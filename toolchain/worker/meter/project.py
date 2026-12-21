"""Independent, disposable timers for graph, cache and kernel loading work."""

import hashlib
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = {
    "session/checks": "check_modules check_modules_on check_modules_once",
    "session/checking": (
        "elaborate_graph a_turn ends_the_last_turn chooses begins comes_to "
        "takes_it_unread looks_for_its_file judges_its_file its_file_holds "
        "leaves_it_unopened loads_it goes_by_its_names parses_it walks_it closes "
        "makes_its_lines files ends takes_back_what_it_made completes_the_reports "
        "lay_out_what_is_to_come enter_by_need enter_what_is_filled_in looks_up "
        "open_what_it_reaches"
    ),
    "session/graph": (
        "load_roots lies_over visit_named follow settle_the_mentions "
        "bring_the_lists_together take_what_is_shown take_in_lower "
        "asks_anew_what_is_passed_on enters_unread read_whole"
    ),
    "session/standing": "new carried_below stands_below mark_now",
    "session/below": "read_whole bytes_in of_a_check parts_of pack_below read_below",
    "session/fetched": "fetch_ahead fetch_in_order take",
    "session/walks": "walk",
    "by_need": (
        "enter_the_rows_of bring bring_in by_hands give_what_is_due "
        "give_unless_shared open_under_symbols hold_late"
    ),
    "artifact": (
        "read_head give_on_trust open_by_need open_late enter_tables "
        "loaded_since"
    ),
    "judged": "read_of",
}


def project():
    root = Path.cwd()
    marker = root.parent / ".disposable-observer"
    if (
        root.name != "rattle"
        or root.parent.name != "copy"
        or marker.is_symlink()
        or not marker.is_file()
        or marker.stat().st_size
        or any((d / ".git").exists() for d in (root, root.parent, root.parent / "antt"))
    ):
        raise RuntimeError("only a disposable instrumented workspace")
    src = root.parent / "antt/crates/antt-elab/src"
    pins = (HERE / "before.sha256").read_bytes()
    if hashlib.sha256(pins).hexdigest() != "5eeacbadf9631019a2dd8f8afdc7cb6e182e5610273a55059b469db48d55d026":
        raise RuntimeError("changed review inputs")
    inputs = {}
    for pair in pins.decode().splitlines():
        digest, name = pair.split("  ")
        path = src / name
        if path.is_symlink() or path.stat().st_nlink != 1:
            raise RuntimeError("alias")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise RuntimeError("unexpected source " + name)
        inputs[name] = data.decode()
    locations = []
    for stem, functions in SOURCES.items():
        name = f"{stem}.rs"
        data = inputs[name]
        for function in functions.split():
            key = stem.split("/")[-1] + "." + function
            matches = list(re.finditer(
                r"(?m)^[ \t]*(?:pub(?:\([^\n)]*\))? +)?fn " + function + r"\b", data
            ))
            if len(matches) != 1:
                raise RuntimeError(f"unreviewed function {key}")
            start = matches[0].start()
            # open_what_it_reaches destructures Opens in its parameters.
            # Select the body only after all argument parentheses close.
            depth = 1
            cursor = data.index("(", start) + 1
            while depth:
                depth += (data[cursor] == "(") - (data[cursor] == ")")
                cursor += 1
            at = data.index("{", cursor)
            if ";\n" in data[start:at] or data[at + 1] != "\n":
                raise RuntimeError(f"unreviewed opening at {key}")
            end = ""
            if key == "checks.check_modules":
                end = "\n    let _proven_sample_end = crate::session::proven_sample::End;"
            hook = f"{end}\n    let _proven_sample = crate::session::proven_sample::begin({len(locations)});"
            data = data[:at + 1] + hook + data[at + 1:]
            locations.append('"' + key + '"')
        inputs[name] = data
    probe = (HERE / "clock.rs").read_text()
    items = ",\n".join(locations)
    names = f"const NAMES: [&str; {len(locations)}] = [\n{items}\n];\n"
    inputs["session.rs"] += "\npub(crate) mod proven_sample {\n" + names + probe + "\n}\n"
    for name in sorted(inputs):
        result = inputs[name].encode()
        (src / name).write_bytes(result)
        print(hashlib.sha256(result).hexdigest(), " " + name)


if __name__ == "__main__":
    project()
