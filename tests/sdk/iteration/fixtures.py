"""Bind the four separately pre-reviewed input trees to installed policy and SDK files."""

import re
from pathlib import Path

from limits import VIEWS
from probes import require, sha
from subjects import (
    ENV,
    FIXTURE,
    GOAL,
    PROOF,
    checksum,
    direct,
    files,
    identity,
    local,
    read,
    sub,
)


def split_proof(broken, repaired):
    """Derive the original location from the exact submitted text, not the renderer."""
    lines = repaired.splitlines(keepends=True)
    holes = [i for i, line in enumerate(lines) if line.startswith(GOAL + " known = ")]
    require(len(holes) == 1, "expected one independently named obligation")
    index = holes[0]
    line = lines[index]
    require(line.endswith("\n") and "?" not in line, "invalid baseline proof")
    lines[index] = GOAL + " known = ?\n"
    require(
        broken == "".join(lines), "different failure edit or unrelated proof changes"
    )
    return index + 1, lines[index].index("?") + 1


def installed_files(root, keys, sources):
    """Reject extra payloads, execute bits, links, special files and prepared outputs."""
    require(files(root) == sources and bool(sources), "fixture tree or digest mismatch")
    expected_dirs = {
        parent
        for name in sources
        for parent in (root / name).parents
        if parent.is_relative_to(root) and parent != root
    }
    require(
        {p for p in root.rglob("*") if p.is_dir()} == expected_dirs,
        "unexpected empty directory",
    )
    for name in sources:
        path = direct(root, name)
        require(
            name in keys
            and not set(Path(name).parts).intersection({".git", "out"})
            and path.stat().st_mode & 0o111 == 0
            and not path.read_bytes().startswith(b"\x7fELF"),
            "unexpected source or executable",
        )


class Fixtures:
    def __init__(self, controls, pin, lock, documents, project):
        plan = read(direct(controls, "plan.json"), pin)
        manifest = read(lock, plan["sdkLockSha256"])
        self.compiler = checksum(manifest["origin"]["compilerSha256"])
        self.cli = checksum(plan["cliSha256"])
        self.revision = plan["revision"]
        self.lock = checksum(plan["sdkLockSha256"])
        self.session = plan["session"]
        self.oracle = checksum(plan["oracleSha256"])
        self.resident = plan.get("residentWatcher") is True
        require(
            set(plan)
            == ({"residentWatcher"} if self.resident else set())
            | {
                "format",
                "session",
                "revision",
                "cliSha256",
                "sdkLockSha256",
                "oracleSha256",
                "projects",
            }
            and plan["format"] == "proven.iteration.v1"
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", self.session)
            and re.fullmatch("[0-9a-f]{40}", self.revision)
            and self.revision == manifest["origin"]["sourceRevision"]
            and plan["projects"].keys() <= {"endpoint", "domain"}
            and project in plan["projects"]
            and {p.name for p in controls.iterdir()}
            == set(plan["projects"]) | {"plan.json"},
            "unexpected iteration plan",
        )
        # Check the whole mounted control set, even projections not exercised
        # by this isolated guest. It must not be a precomputed result cache.
        for key, other in plan["projects"].items():
            sibling = local(controls, key)
            require(
                set(other) == {"project", "publication", "snapshots"}
                and set(other["snapshots"])
                == set(VIEWS)
                == {p.name for p in sibling.iterdir()},
                "unrecognized fixture roster",
            )
            for version, item in other["snapshots"].items():
                require(
                    set(item) == {"rules", "files", "authoritySha256"}
                    and item["authoritySha256"] is None,
                    "unexpected control or grant",
                )
                installed_files(local(sibling, version), item["files"], item["files"])
        entries = {
            k: checksum(v["sha256"])
            for k, v in manifest["entries"].items()
            if v["kind"] == "file"
        }
        self.bundle = sub(entries, "share/")
        self.upstream = sub(entries, "lib/upstream-cache/")
        self.release = {
            "revision": self.revision,
            "cliSha256": self.cli,
            "sdkLockSha256": self.lock,
        }
        self.documents = {}
        self.documents_root = documents
        self.registry = self.document("projects.json")
        self.kind = project
        self.root = local(controls, project)
        spec = plan["projects"][project]
        self.name = spec["project"]
        self.publication = spec["publication"]
        require(
            self.registry["revision"] == self.revision
            and self.registry["image"]
            and self.upstream
            and set(spec) == {"project", "publication", "snapshots"}
            and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", self.publication)
            and set(spec["snapshots"])
            == {p.name for p in self.root.iterdir()}
            == set(VIEWS),
            "different registry, application or snapshot roster",
        )
        self.sources, self.rules, self.claims = {}, {}, {}
        for view in VIEWS:
            self.bind(view, spec["snapshots"][view])
        require(
            self.rules["repair"] == self.rules["broken"]
            and self.sources["broken"]
            == {**self.sources["repair"], PROOF: self.sources["broken"][PROOF]}
            and all(
                s.keys() == self.sources["baseline"].keys()
                for s in self.sources.values()
            ),
            "repair changed the policy or another file",
        )
        self.line, self.column = split_proof(
            *(
                direct(self.root / who, PROOF).read_bytes().decode()
                for who in ("broken", "repair")
            )
        )
        self.validate_changes()

    def document(self, key):
        selected = self.documents[key] = self.bundle[key]
        return read(direct(self.documents_root, key), selected)

    def bind(self, view, item):
        name = item["rules"]
        require(
            set(item) == {"rules", "files", "authoritySha256"}
            and item["authoritySha256"] is None
            and name.startswith("reviews/")
            and name.endswith(".json")
            and name in self.registry["policies"]
            and name
            == (
                (
                    "reviews/hello.json"
                    if view == "edited"
                    else "reviews/hello-edited.json"
                )
                if self.kind == "endpoint"
                else f"reviews/iteration-{'repair' if view == 'broken' else view}.json"
            ),
            "expected implicit installed authority",
        )
        rule = self.rules[view] = self.document(name)
        baseline = rule["baseline"]
        expected = sub(self.bundle, baseline + "/")
        require(
            rule["project"] == self.name
            and rule["publication"] == self.publication
            and rule["profile"] == "general-v1"
            and not rule.get("parents")
            and not rule.get("added")
            and not rule.get("operator")
            and rule["b15"] is False
            and rule["writable"] == [PROOF]
            and rule["required"] == [1001, 1002, 1003]
            and (
                baseline.startswith("examples/")
                if self.kind == "endpoint"
                else baseline
                == "validation/iteration/" + ("repair" if view == "broken" else view)
            ),
            "foreign project, review or permissions",
        )
        self.claims[view] = self.document(rule["claims"])["properties"]
        for key in [rule["reference"], *[v["source"] for v in self.claims[view]]]:
            self.documents[key] = self.bundle[key]
            require(
                sha(direct(self.documents_root, key)) == self.bundle[key],
                "different protected claim",
            )
        actual = self.sources[view] = item["files"]
        require(actual.keys() == expected.keys(), "unexpected reviewed project paths")
        if view == "broken":
            edit = {PROOF: actual[PROOF]}
            require(
                rule.get("approvedEdits") == [edit] and actual == {**expected, **edit},
                "failure edit was not approved for this baseline",
            )
        else:
            require(actual == expected, "wrong or altered reviewed project")

    def validate_changes(self):
        if self.kind == "endpoint":

            def patch(before, after):
                return {
                    k: {
                        "before": self.sources[before][k],
                        "text": direct(self.root / after, k).read_bytes().decode(),
                    }
                    for k, v in self.sources[after].items()
                    if v != self.sources[before][k]
                }

            # The signed SDK quickstart controls use the reverse direction.
            # Reconstruct that independent frozen fixture exactly, including terms.
            hello = {
                "edit": patch("edited", "baseline"),
                "editedMessage": "Hello, Proven!",
                "broken": patch("repair", "broken"),
                "goal": GOAL,
            }
            require(
                self.name == self.publication == "hello"
                and self.sources["baseline"] == self.sources["repair"]
                and self.sources["edited"] == sub(self.bundle, "templates/hello/")
                and self.registry["starter"] == "examples/hello"
                and identity(hello) == FIXTURE
                and self.rules["edited"]["baseline"] == "examples/hello"
                and self.rules["baseline"]["baseline"] == "examples/hello-edited",
                "expected the two original Hello variants",
            )
        else:
            from domain import validate_changes

            validate_changes(self)

    def source_id(self, view):
        return identity(
            [
                self.name,
                "general-v1",
                self.sources[view],
                self.bundle,
                self.revision,
                self.cli,
            ]
        )

    def environment(self, grant):
        require(grant is None, "unexpected external authority")
        return ENV.copy()
