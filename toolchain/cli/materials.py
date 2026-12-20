"""Assemble the two project entry points and portable Proven procedures."""

import re
from pathlib import Path

from toolchain.cli.prepare import REPO, copy, direct, relative, require, sha

NAMES = (
    "proven-create-app",
    "proven-add-endpoint",
    "proven-write-contract",
    "proven-fix-proof",
    "proven-debug",
)
BASE = "skills/proven-endpoint"
COMMON = {
    BASE + "/SKILL.md",
    *(
        BASE + "/references/" + name + ".md"
        for name in ("application", "diagnostics", "languages")
    ),
}


def entries():
    files = {"AGENTS.md": "skills/project.md", "CLAUDE.md": "skills/project.md"}
    files.update({name: name for name in sorted(COMMON)})
    for name in NAMES:
        origin = "skills/" + name + "/SKILL.md"
        for prefix in ("", ".claude/", ".agents/"):
            files[prefix + origin] = origin
    return files


def assemble(project, tracked):
    for name, origin in entries().items():
        copy(REPO / origin, project / name, tracked[origin])
    return inspect(project, tracked)


def inspect(project, tracked=None):
    """Validate a created project itself. No implicit access to a source tree."""
    project = direct(Path(project).absolute(), True)
    digests = {name: sha(project / name) for name in entries()}
    for name, origin in entries().items():
        if tracked is not None:
            require(digests[name] == tracked[origin], "unapproved resource " + origin)
        if name != "AGENTS.md":
            require(
                digests[name] == digests.get(origin, digests["AGENTS.md"]),
                "skill drift " + name,
            )
        content = (project / name).read_text()
        if name.endswith("/SKILL.md"):
            key = name.split("/")[-2]
            require(
                re.match(
                    r"^---\nname: " + re.escape(key) + r"\ndescription: [^\n]+\n---\n",
                    content,
                ),
                "invalid skill header " + name,
            )
        for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", content):
            if link.startswith("https://"):
                require(
                    link == "https://github.com/anthropics/rattle/tree/"
                    "3237c1496bb7566637d2bacf51c67d8c984d4e56",
                    "unapproved external link",
                )
                continue
            resolved = ((project / name).parent / link).resolve(strict=True)
            require(
                relative(resolved.relative_to(project).as_posix()) in digests,
                "undeclared instruction dependency " + link,
            )
    return digests
