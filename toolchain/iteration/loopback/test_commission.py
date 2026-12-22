"""Inert negative controls. Never launch a compiler, client, guest, listener or Bazel."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
                str(REPO / "tests/sdk/developer"), str(REPO / "tests/sdk"),
                str(REPO / "toolchain/install-checks")]

import commission
import rust_receipts as rr
from common import digest, read, sha
from toolchain.iteration.loopback import commission_audit as a
from toolchain.iteration.loopback import commission_evidence as evidence
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback import commission_review as review
from toolchain.iteration.loopback import prepare

PIN = "a" * 64
OTHER = "b" * 64
UUID = "00000000-0000-4000-8000-000000000001"
KEY = a.LOGIC


def receipt(run, rule, approval, files, number, observed=True):
    """Minimal protocol fixture with independently ordered frames."""
    base = 100 * number
    command = dict(protocol=1, nonce=f"{base:064x}", pid=base + 2, start=6, sandbox=number,
                   device=9, inode=base + 12, executable=a.DRIVER, driverSha256=policy.CLIENT,
                   peerPid=run["peer"]["pid"], peerStart=run["peer"]["start"], argv=rule["argv"])
    grant = dict(requestSha256=a.stamp(command), challenge=f"{base + 1:064x}", project="hello",
                 planSha256=run["planSha256"], graphSha256=a.h.CONFIG, commandSha256=approval,
                 actionSha256=rule["actionSha256"], inputsSha256=files["inputsSha256"],
                 invocation=run["invocation"], compilerSha256=policy.ENGINE, generation=None, entered=None)
    ready = dict(grantSha256=a.stamp(grant), requestSha256=a.stamp(command), challenge=grant["challenge"])
    t = run["startNs"]
    process = dict(pid=base + 3, start=7, observedImage=observed, startNs=t + 40, stopNs=t + 65,
                   elapsedNs=25, compiler=policy.WORKER, compilerSha256=policy.ENGINE)
    end = dict(grantSha256=a.stamp(grant), readySha256=a.stamp(ready), resultSha256=None,
               process=process, exit=0)
    driver = dict(run["peer"], pid=base + 2, start=6, parent=base + 1, device=5, inode=23,
                  exe=a.EXEC + a.DRIVER, exeSha256=policy.CLIENT)
    wrapper = dict(run["peer"], pid=base + 1, start=5, parent=run["server"]["pid"], device=5,
                   inode=42, exe=a.WRAPPER, exeSha256=a.WRAPPER_SHA)
    return dict(request=command, grant=grant, ready=ready, result=None, completion=end,
                acknowledged=dict(completionSha256=a.stamp(end), nonce=command["nonce"]),
                primary=rule["primary"], family=dict(driver=driver, wrapper=wrapper, daemon=run["server"]),
                acceptedNs=t + 5, issuedNs=t + 17, startedNs=t + 17, receivedNs=t + 72, closedNs=t + 76,
                inputsSha256=files["inputsSha256"], outputsSha256=files["outputsSha256"], trace=None)


def profiles():
    lock = {"entries": {}, "origin": {"sourceRevision": "f" * 40}}
    tools = [*prepare.NATIVE_TOOLS, HERE / "commission.py", HERE / "commission_profile.py"]
    plan = {"format": "proven.iteration.v1", "releaseCredit": False, "signed": False,
            "controller": "f" * 40, "revision": "f" * 40, "session": "gh-2-1",
            "cliSha256": PIN, "sdkLockSha256": OTHER,
            "inputs": {**dict.fromkeys((*policy.CONFIG, "edit.json"), PIN),
                       "experiment.txt": digest(policy.MARKER)},
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "rustPeer": dict(prepare.NATIVE),
            "loopbackProbe": {"format": prepare.PROFILE, "releaseCredit": False,
                              "tools": {p.name: sha(p) for p in tools}}}
    return plan, lock


class Controls(unittest.TestCase):
    def setUp(self):
        self.run_row = dict(invocation=UUID, peer=dict(pid=2, start=1), server=dict(pid=3, start=2),
                            planSha256=PIN, startNs=1, stopNs=400, elapsedNs=380)
        self.rules = {key: dict(primary=key, argv=[a.DRIVER, key], mnemonic=kind,
                                owner=owner, actionSha256=PIN, spawnSha256=OTHER)
                      for key, (kind, owner) in sorted(a.roster().items())}
        self.files = dict.fromkeys(self.rules, dict(inputsSha256=PIN, outputsSha256=OTHER))
        self.rows = {k: receipt(self.run_row, rule, PIN, self.files[k], i)
                     for i, (k, rule) in enumerate(self.rules.items(), 1)}

    def replay(self, data=None):
        value = dict(format="proven.compiler-actions.v1", approvalSha256=PIN, invocation=UUID,
                     commands=self.rows, idle={})
        return a.journal(a.wire(value) if data is None else data, self.run_row, PIN,
                         self.rules, self.files, {1, 2, 3})

    def test_strict_enrollment(self):
        plan, lock = profiles()
        component = {"plan": {}}
        key = digest(policy.encode(component) + b"\n")
        plan["workerCommission"] = policy.settings(key)
        self.assertEqual(plan["loopbackProbe"]["tools"].keys(), policy.TOOLS)
        self.assertFalse(prepare.selected(policy.MARKER))
        for key, setting in [("signed", 0), ("releaseCredit", True), ("session", "gh-2-2"),
                             ("rustPeer", {**prepare.NATIVE, "project": "admission"}),
                             ("warmGraphProto", None), ("rattleTicket", {}), ("reload", {}),
                             ("workerCommission", {**policy.settings(key), "mode": "warm"})]:
            altered = {**plan, key: setting}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "enrollment"):
                policy.check(altered, policy.MARKER, lock, component)
        with self.assertRaises(ValueError):
            rr.collect([], ["graph", "upstream", "program"], commission=True)
        with self.assertRaises(ValueError):
            rr.collect([], ["graph", "upstream"], commission=True, wire=True)

    def test_exact_preludes(self):
        for name in (a.LOGIC, a.LINUX):
            prefix = "" if name == a.LOGIC else (
                f"cp -RL {a.LOGIC}/. {a.LINUX}\nchmod -R u+w {a.LINUX}\n"
            )
            script = f'set -e\n{prefix}exec {a.DRIVER} "$@"'
            words = ["/bin/bash", "-c", script, "", "logic", "--output", name]
            self.assertEqual(a.direct_args(name, words), [a.DRIVER, *words[4:]])
            with self.assertRaises(ValueError):
                a.direct_args(name, [*words[:2], script + " ", *words[3:]])
        with self.assertRaises(ValueError):
            a.direct_args(a.PREFIX + "other", ["/bin/bash", "-c", ""])

    def test_complete_replay_and_refusal_persisted_after_all_commands(self):
        result = self.replay()
        self.assertEqual(review.accepted(result)["observedImages"], 51)
        missing = [list(self.rules)[j] for j in (0, 3, 50)]
        for key in missing:
            n = self.rows[key]["request"]["sandbox"]
            self.rows[key] = receipt(self.run_row, self.rules[key], PIN, self.files[key], n, False)
        result = self.replay()
        self.assertEqual(result["unobservedImages"], missing)
        self.assertEqual(len(result["commands"]), 51)
        with tempfile.TemporaryDirectory() as work, patch.object(evidence, "retain"), \
                patch.object(review, "inspect", return_value=result):
            root = Path(work)
            (root / "evidence").mkdir()
            with self.assertRaisesRegex(ValueError, "missing worker image"):
                review.finish(root)
            self.assertEqual(read(root / "evidence/commission-review.json"), result)
            with self.assertRaisesRegex(ValueError, "missing worker image"):
                review.review(root)

    def test_mutated_frames(self):
        for path, alternate in [
            ("request.executable", "/tmp/rattle"), ("request.protocol", True), ("request.pid", 1),
            ("request.peerPid", 7), ("request.argv", []), ("request.nonce", OTHER),
            ("grant.challenge", PIN), ("grant.compilerSha256", policy.PRISTINE),
            ("grant.entered", {}), ("grant.planSha256", OTHER), ("grant.commandSha256", OTHER),
            ("ready.challenge", OTHER), ("completion.process.compilerSha256", policy.CLIENT),
            ("completion.process.observedImage", 1), ("completion.process.startNs", 2),
            ("completion.exit", 1), ("completion.resultSha256", PIN), ("acknowledged.nonce", OTHER),
            ("family.wrapper.exe", a.DRIVER), ("family.driver.parent", 2),
            ("family.daemon.pid", 10), ("family.driver.mount", "mnt:[9]"),
            ("result", {}), ("trace", {}), ("receivedNs", 4000), ("issuedNs", 19),
            ("closedNs", 4000), ("closedNs", 4), ("closedNs", None),
            ("outputsSha256", PIN), ("primary", "app"),
        ]:
            with self.subTest(field=path):
                replaced = copy.deepcopy(self.rows[KEY])
                parent = replaced
                *parents, field = path.split(".")
                for name in parents:
                    parent = parent[name]
                parent[field] = alternate
                with patch.dict(self.rows, {KEY: replaced}), self.assertRaises(ValueError):
                    self.replay()

    def test_ambiguity_and_cache(self):
        with self.assertRaises(ValueError):
            self.replay(b'{"commands":{},"commands":{}}')
        self.rows.pop(KEY)
        with self.assertRaises(ValueError):
            self.replay()
        with self.assertRaises(ValueError):
            a.layout({"extra": PIN}, {"tree": True}, KEY)
        with self.assertRaises(ValueError):
            a.executions([{"cacheHit": True, "runner": "disk cache hit"}], self.rules, {})
        index = {"ac/00/" + f"{i:064x}": PIN for i in range(56)}
        keys = {k.split("/")[-1]: {} for k in index}
        index["cas/aa/" + PIN] = PIN
        self.assertEqual(evidence.cache(index, {KEY: PIN}, keys)["ac"], 56)
        for candidate in ({**index, "cas/aa/" + PIN: OTHER}, {**index, "ac/../" + PIN: PIN},
                          {**index, "cas/aa/" + OTHER: OTHER}, {**index, "ac/aa/" + PIN: PIN}):
            with self.assertRaises(ValueError):
                evidence.cache(candidate, {KEY: PIN}, keys)
        with self.assertRaises(ValueError):
            evidence.cache(index, {KEY: OTHER}, keys)
        with self.assertRaises(ValueError):
            evidence.cache(index, {KEY: PIN}, dict.fromkeys([PIN, *list(keys)[:-1]]))


class DirectoryEvidence(unittest.TestCase):
    def test_exact_lifetime(self):
        periods = set()
        request = {"device": 9, "inode": 18}
        run = {"startNs": 1, "stopNs": 140}

        def add(start, received, closed):
            a.lifetime(periods, request, dict(acceptedNs=start, receivedNs=received, closedNs=closed), run)

        add(35, 40, 75)
        add(11, 22, 34)
        add(76, 80, 90)
        for numbers in [(1, 3, 11), (20, 35, 45), (75, 76, 79), (50, 51, 52),
                        (1, 10, 100), (90, 91, 93), (91, 98, 97), (95, 98, 141)]:
            with self.subTest(interval=numbers), self.assertRaises(ValueError):
                add(*numbers)
        request["inode"] = 19
        add(1, 22, 123)

    def test_development_links_are_separate_from_ready_files(self):
        alias = evidence.commission_aliases
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            expected = {}
            for i, (src, dst) in enumerate(alias.LINKS.items()):
                path = root / dst.removeprefix(a.PREFIX)
                path.parent.mkdir(parents=True)
                path.write_bytes(dst.encode())
                expected[dst] = sha(path)
                path.with_suffix(".rts").symlink_to(a.EXEC + dst if i % 2 else path.name)
            products, links = alias.scan(root)
            self.assertEqual(products, expected)
            alias.check(links, alias.LINKS, products)
            key, dest = next(iter(alias.LINKS.items()))
            for test in ("", dest, a.EXEC + dest + ".old", "../" + dest, "/other/" + dest,
                         "./" + Path(dest).name, a.EXEC + list(alias.LINKS.values())[1]):
                with self.subTest(link=test), self.assertRaises(ValueError):
                    alias.check({**links, key: test}, alias.LINKS, products)
            for changed in ({}, {**links, "else": dest}):
                with self.assertRaises(ValueError):
                    alias.check(changed, alias.LINKS, products)
            for changed in ({}, {**products, key: products[dest]}, {**products, dest: "wrong"}):
                with self.assertRaises(ValueError):
                    alias.check(links, alias.LINKS, changed)
            (root / "unexpected").hardlink_to(root / dest.removeprefix(a.PREFIX))
            with self.assertRaisesRegex(ValueError, "hard-linked"):
                alias.scan(root)


if __name__ == "__main__":
    unittest.main()
