"""Private, network-free unit controls. These cannot make a release decision."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).absolute().parent))

import chain
import check
import developer
import fixtures
import scope
from files import digest, encode, identity, inventory, parse
from pages import Page, cell
from views import audit, inventory_profile, read_view


def validate(*args):
    return check.validate(check.options().parse_args([str(x) for x in args]))


def amend(path, key, value):
    data = parse(path.read_bytes())
    node = data
    for name in key[:-1]:
        node = node[name]
    node[key[-1]] = value
    path.write_bytes(encode(data))


class Human(unittest.TestCase):
    def test_exact_independent_si_cells_and_links(self):
        raw = ("| SI04 | PASS | DISTRIBUTION | A&#124;B | rev | run | check, &lt;x&gt; | "
               "[a &amp; b](./a%20%26%20b), [x&#126;y](./x%7Ey) | Unavailable |\n").encode()
        row = dict(id="SI04", status="PASS", kind="DISTRIBUTION", reviewer="A|B", revision="rev",
                   runId="run", command=["check", "<x>"], evidence=["a & b", "x~y"], gap=None)
        fields = "id status kind reviewer revision runId command evidence gap"
        Page(raw).record(row, fields)
        for k, v in zip(fields.split(), ("SI05", "FAIL", "TIMING", "C", "next", "other",
                                         ["check"], ["x~y", "a & b"], "gap")):
            with self.subTest(k=k), self.assertRaisesRegex(ValueError, "Markdown"):
                Page(raw).record({**row, k: v}, fields)
        for bad in (b"../x", b"/path", b"https://outside", b"x~y"):
            with self.subTest(url=bad), self.assertRaisesRegex(ValueError, "Markdown"):
                Page(raw.replace(b"./x%7Ey", bad)).record(row, fields)

    def test_structured_text(self):
        self.assertEqual(cell({"line": 2, "path": "file&#", "column": 1}),
                         '{"column"&#58;1,"line"&#58;2,"path"&#58;"file&amp;&#35;"}')
        self.assertEqual(cell("a\t|<>\n\u202e"), "a\\t&#124;&lt;&gt;\\n\\u{202e}")
        self.assertEqual(cell([]), "—")

    def test_ambiguous_raw_records(self):
        for bad in (b'{"status":1,"status":2}', b'{"value":NaN}'):
            with self.assertRaises(ValueError):
                parse(bad)


class Temporary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.temp = Path(directory.name)

    def prepare(self, public):
        self.root, self.doc, self.auth, self.docket = fixtures.released(self.temp, public)
        self.options = ["--authentication", *self.auth, "--docket-sha256", self.docket]

    def renewed(self):
        # Replace the outer test pin too, to isolate checks below the file ledger.
        path = self.auth[0]
        amend(path, ["outputSha256"], identity(inventory(self.root)))
        self.options[2] = digest(path.read_bytes())

    def release(self):
        return validate("release", self.root, *self.options)


class Files(Temporary):
    def setUp(self):
        super().setUp()
        self.path = self.temp / "base"
        self.doc, _, _ = fixtures.run(self.path, "base", 1)
        self.files = inventory(self.path)

    def test_exact_direct_views(self):
        result = validate("run", self.path, "--files-sha256", identity(self.files))
        self.assertEqual(result["report"]["reportedStatus"], "PASS")
        self.assertFalse(result["issuesDecision"])
        self.assertEqual(result["report"]["expanded"], "NOT_RUN")
        with self.assertRaisesRegex(ValueError, "unrelated run"):
            validate("run", self.path, "--files-sha256", "0" * 64)

    def test_wrong_name_and_aliases(self):
        link = self.temp / "alias"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(ValueError, "indirect"):
            check.scan(link)
        link.unlink()
        self.path.rename(link)
        with self.assertRaisesRegex(ValueError, "directory identity"):
            check.scan(link)

    def test_unsafe_local_files(self):
        link = self.path / "link"
        for operation in (link.hardlink_to, link.symlink_to):
            operation(self.path / "report.md")
            with self.assertRaisesRegex(ValueError, "indirect"):
                inventory(self.path)
            link.unlink()

    def test_sidecar_and_unresolved_link(self):
        for key in ("inputs.json", "diagnostics.jsonl"):
            path = self.path / key
            before = path.read_bytes()
            path.write_bytes(before + b"\n")
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "different"):
                read_view(self.path, inventory(self.path))
            path.write_bytes(before)
        (self.path / "example.log").unlink()
        with self.assertRaisesRegex(ValueError, "unresolved report link"):
            read_view(self.path, inventory(self.path))

    def test_schema_input_maps_and_actions(self):
        for parts, replacement in (
            (["run", "unknown"], "x"), (["run", "schemaVersion"], 2), (["inputs", "afterSha256"], "0" * 64),
            (["inputs", "sha256"], identity(self.doc["inputs"]["files"])),
            (["build", "exclusions"], None), (["build", "publishedSha256"], "1" * 64),
            (["build", "actions", 0, "outputs"], {"file": "3" * 64}),
            (["checks", "present"], ["V01"]), (["checks", "assumptions", 1, "id"], "A01"),
            (["checks", "reviews", 1, "kind"], "TIMING"),
            (["checks", "tests", 7, "probeSha256"], self.doc["build"]["executedSha256"]),
            (["properties", 2, "actionId"], "other"),
        ):
            changed = deepcopy(self.doc)
            parent = changed
            for key in parts[:-1]:
                parent = parent[key]
            parent[parts[-1]] = replacement
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                audit(changed)

    def test_base_cannot_cover_extension_or_false_kill(self):
        with self.assertRaisesRegex(ValueError, "inventory claim set"):
            inventory_profile(self.doc, True)
        self.doc["checks"]["mutations"][1]["goal"] = "parse failure"
        with self.assertRaisesRegex(ValueError, "wrong semantic kill"):
            inventory_profile(self.doc, False)


class Release(Temporary):
    def test_exact_r7_and_identical_status_but_wrong_si_fields(self):
        self.prepare(True)
        result = self.release()
        self.assertEqual((result["report"]["expanded"], result["release"]["records"]), ("PASS", 118))
        self.assertEqual(result["release"]["attachments"]["sdk"]["status"], "CANDIDATE_CROSS_CHECKED")
        self.assertEqual(result["report"]["siMissing"], {})
        with self.assertRaisesRegex(ValueError, "needs its own"):
            validate("run", self.root, "--files-sha256", identity(inventory(self.root)))
        path = self.root / "report.md"
        original = path.read_bytes()
        line = next(s for s in original.splitlines() if s.startswith(b"| SI04 | PASS | DISTRIBUTION |"))
        for changed in (line.replace(b"fixture", b"impersonation"), line.replace(b"read-only", b"other"),
                        line.replace(b"qualification.json)", b"timings.json)"), b"", line + b"\n" + line):
            self.assertNotEqual(line, changed)
            path.write_bytes(original.replace(line, changed))
            with self.assertRaisesRegex(ValueError, "Markdown"):
                read_view(self.root, inventory(self.root))

    def test_serde_and_markdown_drift_together(self):
        self.prepare(True)
        for field, altered in (("revision", "other"), ("runId", "another"), ("reviewer", "other"), ("command", ["other"])):
            changed = deepcopy(self.doc)
            changed["checks"]["reviews"][-1][field] = altered
            fixtures.write_view(self.root, changed)
            self.renewed()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "reviewed evidence"):
                self.release()

    def test_wrong_docket_scope_or_receipt(self):
        self.prepare(False)
        result = self.release()
        self.assertEqual((result["report"]["expanded"], result["release"]["records"]), ("NOT_RUN", 78))
        with self.assertRaisesRegex(ValueError, "docket"):
            validate("release", self.root, "--authentication", *self.auth, "--docket-sha256", "1" * 64)
        with self.assertRaisesRegex(ValueError, "digest"):
            validate("release", self.root, "--authentication", self.auth[0], "1" * 64, "--docket-sha256", self.docket)
        amend(self.root / "release/checker/receipt.json", ["stage"], "publicRelease")
        with self.assertRaisesRegex(ValueError, "acquisition"):
            self.release()
        self.renewed()
        with self.assertRaisesRegex(ValueError, "checker"):
            self.release()

    def test_broken_dossier_and_raw_records(self):
        self.prepare(True)
        for path, issue in (
            ("release/lineage.json", "subjects"), ("release/records/F15.json", "criterion"),
            ("release/runs/extension/inputs.json", "original ledger"),
            ("release/runs/base/diagnostics.jsonl", "original ledger"),
            ("release/runs/reproduction/report.md", "original ledger"),
            ("release/runs/replay/bin/inventory", "original ledger"),
            ("release/roles/405.json", "role digests"),
            ("release/checker/identities.json", "checker transcript"),
            ("release/support/sdk-r7/timings.json", "criterion"),
            ("release/support/foundation/resources.json", "criterion"),
        ):
            original = (self.root / path).read_bytes()
            if "lineage" in path:
                amend(self.root / path, ["measurements", "extension", "seal", "elf"], "d" * 64)
            else:
                fixtures.put(self.root, path, original + b" ")
            self.renewed()
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, issue):
                self.release()
            fixtures.put(self.root, path, original)

    def test_clock_or_superseded_sdk_qualification(self):
        self.prepare(True)
        folder = self.root / "release/support"
        files = inventory(folder)
        docket = parse((self.root / "release/docket.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "measurement"):
            scope.attachments(folder, files, {**docket, "recheckMs": 1}, {})
        for key in fixtures.PUBLIC + [fixtures.CLOCKS]:
            with self.subTest(item=key), self.assertRaisesRegex(ValueError, "attachment"):
                scope.attachments(folder, {**files, key: "9" * 64}, docket, {})

    def test_roles_replay_and_program(self):
        self.prepare(False)
        for path, field, reason in (
            ("release/lineage.json", ["comparisons", "replay", "differentExecutable"], "reproduction"),
            ("release/lineage.json", ["comparisons", "reproduction", "decision", "contracts"], "contract"),
        ):
            original = (self.root / path).read_bytes()
            amend(self.root / path, field, True)
            self.renewed()
            with self.assertRaisesRegex(ValueError, reason):
                self.release()
            fixtures.put(self.root, path, original)
        base = self.temp / "original/base"
        fixtures.put(base, "bin/inventory", b"different")
        with self.assertRaisesRegex(ValueError, "ELF"):
            chain.strict(base, inventory(base), parse((base / "report.json").read_bytes()))


class Distribution(Temporary):
    direct = {
        "SI04": ["sdk-r8/" + k for k in ("descriptor.json", "qualification.json", "differences.json", "REVIEW.md")],
        "SI05": ["sdk-r8/" + k for k in ("timings.json", "qualification.json", "REVIEW.md")],
    }

    def candidate(self, public=True, **kwargs):
        root, _, auth, docket = fixtures.released(self.temp, public, revision=fixtures.R8, **kwargs)
        return validate("release", root, "--authentication", *auth, "--docket-sha256", docket)

    def test_exact_r8_and_minimum_direct_references(self):
        result = self.candidate(citations=self.direct)
        self.assertFalse(result["issuesDecision"])
        self.assertEqual(result["release"]["records"], 118)
        sdk = result["release"]["attachments"]["sdk"]
        self.assertEqual(sdk["source"]["revision"], fixtures.R8)
        self.assertEqual(sdk["status"], "CANDIDATE_CROSS_CHECKED")
        self.assertEqual(sdk["directSIReferences"], {k: sorted(v) for k, v in self.direct.items()})
        self.assertEqual(sdk["supportSha256"], {k: digest((fixtures.DOCS / k).read_bytes())
                                                for paths in self.direct.values() for k in paths})

    def test_r8_native_has_no_sdk_credit(self):
        result = self.candidate(False)
        self.assertIsNone(result["release"]["attachments"]["sdk"])
        self.assertEqual(result["report"]["expanded"], "NOT_RUN")
        self.assertFalse(result["issuesDecision"])

    def test_r8_rejects_an_internally_consistent_r7_trial_pair(self):
        with self.assertRaisesRegex(ValueError, "source revision"):
            self.candidate(trial_revision=fixtures.R7)

    def test_r8_cannot_borrow_the_entire_r7_sdk(self):
        with self.assertRaisesRegex(ValueError, "attachment"):
            self.candidate(citations={k: fixtures.PUBLIC for k in self.direct})

    def test_missing_direct_link_even_with_full_docket(self):
        # SI04 references every file, including the timing record that SI05 omits.
        with self.assertRaisesRegex(ValueError, "direct SI05"):
            self.candidate(citations={"SI04": sorted(set().union(*self.direct.values())),
                                      "SI05": ["sdk-r8/qualification.json", "sdk-r8/REVIEW.md"]})

    def test_authentic_but_mixed_support(self):
        citations = deepcopy(self.direct)
        citations["SI04"].append("sdk-r7/descriptor.json")
        with self.assertRaisesRegex(ValueError, "attachment"):
            self.candidate(citations=citations)

    def test_native_cannot_relabel_foreign_support(self):
        root, _, _, _ = fixtures.released(self.temp, False, revision=fixtures.R8)
        folder = root / "release/support"
        docket = parse((root / "release/docket.json").read_bytes())
        fixtures.put(folder, "sdk-r8/descriptor.json", (fixtures.DOCS / "sdk-r7/descriptor.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "attachment"):
            scope.attachments(folder, inventory(folder), docket, {})

    def test_stale_inventory_cannot_replace_any_direct_file(self):
        root, _, _, _ = fixtures.released(self.temp, True, revision=fixtures.R8)
        folder = root / "release/support"
        files = inventory(folder)
        docket = parse((root / "release/docket.json").read_bytes())
        records = {k: parse((root / f"release/records/{k}.json").read_bytes()) for k in self.direct}
        for name in sorted(set().union(*self.direct.values())):
            path = folder / name
            original = path.read_bytes()
            path.unlink()
            with self.subTest(path=name), self.assertRaises(FileNotFoundError):
                scope.attachments(folder, files, docket, records)
            path.symlink_to(fixtures.DOCS / name)
            with self.subTest(alias=name), self.assertRaisesRegex(ValueError, "indirect"):
                scope.attachments(folder, files, docket, records)
            path.unlink()
            path.write_bytes(original)

    def test_pins_and_each_direct_reference_in_both_releases(self):
        for revision, prefix in ((fixtures.R7, "sdk-r7"), (fixtures.R8, "sdk-r8")):
            root, _, _, _ = fixtures.released(self.temp / prefix, True, revision=revision)
            folder = root / "release/support"
            files = inventory(folder)
            docket = parse((root / "release/docket.json").read_bytes())
            records = {k: parse((root / f"release/records/{k}.json").read_bytes()) for k in self.direct}
            result = scope.attachments(folder, files, docket, records)
            self.assertEqual(result["sdk"]["source"]["revision"], revision)
            self.assertEqual(len(result["sdk"]["supportSha256"]), 5)
            for name in result["sdk"]["supportSha256"]:
                missing = files.copy()
                del missing[name]
                for broken in (missing, {**files, name: "9" * 64}):
                    with self.subTest(file=name), self.assertRaisesRegex(ValueError, "attachment"):
                        scope.attachments(folder, broken, docket, records)
            for key, names in self.direct.items():
                for name in names:
                    changed = deepcopy(records)
                    del changed[key]["evidence"][name.replace("sdk-r8", prefix)]
                    with self.subTest(key=key, file=name), self.assertRaisesRegex(ValueError, "direct " + key):
                        scope.attachments(folder, files, docket, changed)
                changed = deepcopy(records)
                changed[key]["revision"] = fixtures.R7 if revision == fixtures.R8 else fixtures.R8
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "direct " + key):
                    scope.attachments(folder, files, docket, changed)
            with self.assertRaisesRegex(ValueError, "unknown release"):
                scope.attachments(folder, files, {**docket, "controller": "f" * 40}, records)
            other = "sdk-r7" if prefix == "sdk-r8" else "sdk-r8"
            for path in (other + "/descriptor.json", "sdk-r9/timings.json"):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "attachment"):
                    scope.attachments(folder, {**files, path: "1" * 64}, docket, records)


class R9(Temporary):
    def candidate(self, public=True, **kwargs):
        self.root, self.doc, self.auth, self.docket = fixtures.released(
            self.temp, public, revision=fixtures.R9, **kwargs)
        self.options = ["--authentication", *self.auth, "--docket-sha256", self.docket]
        self.folder = self.root / "release/support"
        self.files = inventory(self.folder)
        self.subject = parse((self.root / "release/docket.json").read_bytes())
        self.records = {k: parse((self.root / f"release/records/{k}.json").read_bytes())
                        for k in ("G6", "G9", "SI04", "SI05")} if public else {}

    def test_signed_attachments_and_separate_developer_decision(self):
        self.candidate()
        result = self.release()
        self.assertFalse(result["issuesDecision"])
        self.assertEqual(result["release"]["records"], 118)
        data = result["release"]["attachments"]
        sdk, dev = data["sdk"], data["developer"]
        self.assertEqual(sdk["source"]["revision"], fixtures.R9)
        self.assertEqual(sdk["status"], "CANDIDATE_CROSS_CHECKED")
        self.assertEqual(sdk["directSIReferences"], {k: sorted(fixtures.R9_LINKS[k]) for k in ("SI04", "SI05")})
        self.assertEqual(dev["directG9References"], sorted(fixtures.R9_LINKS["G9"]))
        for item, keys in ((sdk, ("SI04", "SI05")), (dev, ("G9",))):
            self.assertEqual(item["supportSha256"], {k: digest(fixtures.attachment(k).read_bytes())
                                                     for key in keys for k in fixtures.R9_LINKS[key]})
        self.assertEqual(dev["decision"], parse(fixtures.attachment("developer/eligibility.json").read_bytes()))
        self.assertFalse(dev["decision"]["releaseCredit"])
        self.assertEqual(data["iteration"]["status"], "BLOCKED")
        self.assertEqual(data["iteration"]["criteria"],
                         {code: "BLOCKED" for code in ("LAT01", "LAT02", "LAT03", "LAT04")})
        self.assertFalse(data["iteration"]["releaseCredit"])
        self.assertEqual(dev["run"], 50807289345)
        self.assertEqual((len(dev["warmWindowsNs"]), max(dev["warmWindowsNs"].values())), (16, 4144760100))
        self.assertEqual((len(dev["si05IntervalsNs"]), max(dev["si05IntervalsNs"].values())), (4, 1845265901))

    def test_native_has_no_developer_or_distribution_credit(self):
        self.candidate(False)
        result = self.release()
        self.assertEqual(result["report"]["expanded"], "NOT_RUN")
        self.assertIsNone(result["release"]["attachments"]["sdk"])
        self.assertNotIn("developer", result["release"]["attachments"])
        self.assertEqual(result["release"]["attachments"]["iteration"]["status"], "BLOCKED")

    def test_mixed_trial_or_sdk_and_reassigned_g9_evidence(self):
        links = deepcopy(fixtures.R9_LINKS)
        links["SI05"].append(links["G9"].pop())
        for kwargs, error in (({"trial_revision": fixtures.R8}, "source revision"),
                              ({"citations": {**fixtures.R9_LINKS, **Distribution.direct}}, "attachment"),
                              ({"citations": links}, "direct G9")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as work:
                root, _, auth, docket = fixtures.released(Path(work), True, revision=fixtures.R9, **kwargs)
                with self.assertRaisesRegex(ValueError, error):
                    validate("release", root, "--authentication", *auth, "--docket-sha256", docket)

    def test_each_attachment_and_direct_reference(self):
        self.candidate()
        for key, names in fixtures.R9_LINKS.items():
            changed = deepcopy(self.records)
            changed[key]["revision"] = fixtures.R8
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "direct " + key):
                scope.attachments(self.folder, self.files, self.subject, changed)
            for name in names:
                missing = self.files.copy()
                del missing[name]
                for broken in (missing, {**self.files, name: "0" * 64}):
                    with self.subTest(path=name), self.assertRaisesRegex(ValueError, "attachment"):
                        scope.attachments(self.folder, broken, self.subject, self.records)
                moved = deepcopy(self.records)
                moved["G6"]["evidence"][name] = moved[key]["evidence"].pop(name)
                with self.subTest(path=name, key=key), self.assertRaisesRegex(ValueError, "direct " + key):
                    scope.attachments(self.folder, self.files, self.subject, moved)
        alias = {**self.files, "developer/warm_latency.log": self.files["developer/warm_latency.txt"]}
        with self.assertRaisesRegex(ValueError, "developer attachment"):
            scope.attachments(self.folder, alias, self.subject, self.records)

    def test_direct_evidence_bytes_even_after_inventory(self):
        self.candidate()
        links = set().union(*fixtures.R9_LINKS.values(), {"catalogue.json", "catalogue.md"})
        for name in sorted(links):
            path = self.folder / name
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            with self.subTest(path=name), self.assertRaisesRegex(ValueError, "digest mismatch"):
                scope.attachments(self.folder, self.files, self.subject, self.records)
            path.unlink()
            path.symlink_to(fixtures.attachment(name) if name.startswith(("sdk-r9/", "developer/"))
                            else self.root / "report.md")
            with self.subTest(alias=name), self.assertRaisesRegex(ValueError, "indirect"):
                scope.attachments(self.folder, self.files, self.subject, self.records)
            path.unlink()
            path.write_bytes(raw)

    def test_developer_links_in_both_operator_views(self):
        self.candidate()
        page = self.root / "report.md"
        original = page.read_bytes()
        line = next(s for s in original.splitlines() if s.startswith(b"| G9 | PASS |"))
        for changed in (line.replace(b"eligibility.json)", b"review.json)"), b"", line + b"\n" + line):
            self.assertNotEqual(line, changed)
            page.write_bytes(original.replace(line, changed))
            with self.assertRaisesRegex(ValueError, "Markdown"):
                read_view(self.root, inventory(self.root))
        self.doc["checks"]["gates"]["G9"]["evidence"].pop()
        fixtures.write_view(self.root, self.doc)
        self.renewed()
        with self.assertRaisesRegex(ValueError, "reviewed evidence"):
            self.release()

    def test_rehashed_catalogues_cannot_relabel_the_developer_decision(self):
        self.candidate()
        decision = parse((self.folder / "developer/eligibility.json").read_bytes())
        links = self.records["G6"]["evidence"]
        for name in ("catalogue.json", "catalogue.md"):
            sha = links.pop(name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "direct G6"):
                developer.catalogue(self.folder, self.files, self.records, decision)
            links[name] = sha
        path = self.folder / "catalogue.json"
        raw = path.read_bytes()
        for fields, value in ((["scope"], "native"), (["developer", "releaseCredit"], True),
                              (["developer", "reviewer"], "other"), (["developer", "revision"], fixtures.R8),
                              (["findings", "G6", "evidence"], links), (["findings", "G9", "evidence"], {}),
                              (["findings", "SI04", "runId"], "other"),
                              (["findings", "SI05", "revision"], fixtures.R8)):
            path.write_bytes(raw)
            amend(path, fields, value)
            links[path.name] = self.files[path.name] = digest(path.read_bytes())
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "catalogue"):
                developer.catalogue(self.folder, self.files, self.records, decision)
        links[path.name] = self.files[path.name] = fixtures.put(self.folder, path.name, raw)
        name = "catalogue.md"
        original = (self.folder / name).read_bytes()
        line = next(s for s in original.splitlines() if s.startswith(b"* [developer/warm_latency.txt]"))
        for before, after in ((b"## Developer workflow", b"## Developer workflow\n\n## Developer workflow"),
                              (line, line + b"\n" + line), (line, b""), (b"### G6", b"### G5"),
                              (b"### G9", b"### G9\n\n### G9"), (b"### SI04", b""),
                              (b"codex-oas&#95;tests", b"other"), (b"eligibility.json)", b"request.json)"),
                              (b"warm_latency.txt)", b"review.json)"), (b"timings.json)", b"descriptor.json)"),
                              (b"cannot authorize", b"can authorize")):
            changed = original.replace(before, after, 1)
            self.assertNotEqual(original, changed)
            links[name] = self.files[name] = fixtures.put(self.folder, name, changed)
            with self.subTest(text=before), self.assertRaisesRegex(ValueError, "catalogue"):
                developer.catalogue(self.folder, self.files, self.records, decision)

    def test_acquisitions_and_replays_belong_to_the_observed_job(self):
        packet = {p.split("/", 1)[1]: parse(fixtures.attachment(p).read_bytes())
                  for p in fixtures.R9_LINKS["G9"] if p.endswith(".json")}
        for path, key, value, reason in (
            ("checks/authenticated.json", "job", packet["strict/authenticated.json"]["job"], "acquisition"),
            ("dev/authenticated.json", "releaseCredit", True, "acquisition"),
            ("strict/replay.json", "manifestSha256", "0" * 64, "replay"),
            ("background/replay.json", "suites", packet["checks/replay.json"]["suites"], "replay"),
            ("request.json", "suites", [*packet["request.json"]["suites"], "checks"], "suite roster"),
        ):
            changed = {**packet, path: {**packet[path], key: value}}
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                developer.suites(changed, changed["observations.json"], changed["request.json"])

    def test_warm_window_scope_budget_and_separate_si05(self):
        obs = parse(fixtures.attachment("developer/observations.json").read_bytes())
        raw = parse(fixtures.attachment("sdk-r9/timings.json").read_bytes())
        for row, name in ((obs["suites"]["checks"]["intervalsNs"], "editThroughDiagnosticMcp"),
                          (raw["diagnostics"]["intervalsNs"], "broken-cli")):
            before = row[name]
            for value in (True, 0, 5000000001):
                row[name] = value
                if name == "broken-cli":
                    obs["ownerIntervalsNs"][name] = value
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, "warm window"):
                    developer.intervals(obs, raw)
            row[name] = before
        with self.assertRaisesRegex(ValueError, "SI05"):
            developer.intervals(obs, raw)
        obs["ownerIntervalsNs"]["broken-cli"] = raw["diagnostics"]["intervalsNs"]["broken-cli"]
        obs["suites"]["checks"]["intervalsNs"]["editThroughDiagnosticMcp"] = 5000000000
        self.assertEqual(developer.intervals(obs, raw)["limitNs"], 5000000000)
        del obs["suites"]["checks"]["intervalsNs"]["repairThroughCheckMcp"]
        with self.assertRaisesRegex(ValueError, "timing scope"):
            developer.intervals(obs, raw)


class Denials(Temporary):
    def test_native_full_public_fail_retains_immutable_parent(self):
        self.prepare(False)
        path = self.temp / "denied/base"
        doc, pin = fixtures.denied(path, self.root, self.doc)
        args = ["refusal", path, "--parent", self.root, "--decision-sha256", pin, *self.options]
        result = validate(*args)
        self.assertEqual(result["parent"]["reportedStatus"], "FULL")
        self.assertEqual(result["report"]["reportedStatus"], "FAIL")
        self.assertEqual((result["report"]["original"], result["report"]["expanded"]), ("FULL", "FAIL"))
        self.assertEqual(result["report"]["siMissing"]["SI05"], ["command", "revision", "runId"])
        self.assertFalse(result["issuesDecision"])
        with self.assertRaisesRegex(ValueError, "native authority"):
            validate(*args[:6], "--parent-files-sha256", identity(inventory(self.root)))
        for key, value in (("revision", "invented"), ("command", ["borrowed"]), ("runId", "base")):
            changed = deepcopy(doc)
            changed["checks"]["reviews"][4][key] = value
            fixtures.write_view(path, changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "invented review"):
                validate(*args)
        changed = deepcopy(doc)
        changed["diagnostics"][0]["message"] = "changed"
        fixtures.write_view(path, changed)
        with self.assertRaisesRegex(ValueError, "omitted diagnostic"):
            validate(*args)
        doc["diagnostics"].clear()
        fixtures.write_view(path, doc)
        with self.assertRaisesRegex(ValueError, "report-v1"):
            validate(*args)

    def test_native_denial_from_pr(self):
        base, denied = self.temp / "pr/base", self.temp / "denied/base"
        doc, _, _ = fixtures.run(base, "base", 1)
        _, pin = fixtures.denied(denied, base, doc, False)
        result = validate("refusal", denied, "--parent", base, "--decision-sha256", pin,
                          "--parent-files-sha256", identity(inventory(base)))
        self.assertEqual(result["report"]["original"], "FAIL")
        self.assertEqual(result["report"]["expanded"], "NOT_RUN")
        with self.assertRaisesRegex(ValueError, "different refusal"):
            fixtures.put(denied, "refusal/parent/report.md", b"replaced")
            validate("refusal", denied, "--parent", base, "--decision-sha256", pin,
                     "--parent-files-sha256", identity(inventory(base)))


if __name__ == "__main__":
    unittest.main()
