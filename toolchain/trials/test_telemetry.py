"""Offline observer and shell handoff tests. No trial or credentials required."""

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import telemetry as monitor


class HostOnly(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.evidence = self.root / "out/study/evidence"
        self.evidence.mkdir(parents=True)
        self.proc = self.root / "proc"
        self.system = self.root / "sys"
        self.pipe, self.write = os.pipe()
        self.addCleanup(os.close, self.pipe)
        self.output = io.BytesIO()

    def tearDown(self):
        if self.write is not None:
            os.close(self.write)

    def put(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def stop(self):
        os.close(self.write)
        self.write = None

    def records(self, phase="fetch"):
        file = self.evidence / f"host-{phase}.jsonl"
        self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        lines = file.read_bytes().splitlines(keepends=True)
        self.assertTrue(all(len(line) <= monitor.MAX_BYTES for line in lines))
        self.assertEqual(
            self.output.getvalue(), b"".join(b"PROVEN_HOST " + line for line in lines)
        )
        return [json.loads(line) for line in lines]

    def test_numeric_measurements_and_omissions(self):
        for name, value in {
            "stat": "cpu 1 2 3 4 5 6 7 8 9 10\ncpu1 REDACT\n",
            "meminfo": "MemTotal: 12345 kB\nMemAvailable: 999 kB\nUnrelated: REDACT\n",
            "vmstat": "oom_kill 4\npswpin 3\n",
            "pressure/io": "some avg10=0.1 total=105\nfull avg10=0.0 total=20\n",
            "self/cgroup": "0::/REDACT\n",
            "net/dev": (
                "x\ny\n"
                "lo: 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1\n"
                "REDACT: 500 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n"
                "more: 600 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n"
            ),
        }.items():
            self.put(self.proc / name, value)
        for name, value in {
            "memory.max": "max\n",
            "memory.peak": "801\n",
            "memory.events": "high 1\noom_kill 2\n",
            "cpu.max": "max 100000\n",
            "cpu.stat": "nr_throttled 5\n",
        }.items():
            self.put(self.system / "fs/cgroup/REDACT" / name, value)
        self.put(self.system / "class/dmi/id/sys_vendor", "Microsoft Corporation\n")
        row = monitor.sample(self.proc, self.system)
        self.assertNotIn("REDACT", json.dumps(row))
        self.assertEqual(row["vendor"], 1)
        self.assertEqual(row["cpuTicks"], list(range(1, 9)))
        self.assertEqual(row["memKiB"]["MemAvailable"], 999)
        self.assertIsNone(row["memKiB"]["SwapFree"])
        self.assertEqual(row["vm"]["oom_kill"], 4)
        self.assertEqual(row["psiUs"]["io"], {"some": 105, "full": 20})
        self.assertEqual(row["netErrorsDrops"], [5, 7, 21, 23])
        self.assertEqual(row["cgroup"]["memory.max"], -1)
        self.assertEqual(row["cgroup"]["memory.peak"], 801)
        self.assertEqual(row["cgroup"]["cpuMax"], [-1, 100000])
        self.assertEqual(row["cgroup"]["cpu"]["nr_throttled"], 5)
        self.assertEqual(row["cgroup"]["events"]["oom_kill"], 2)

    def test_unsupported_or_malformed_counters_are_unknown(self):
        self.put(self.proc / "vmstat", "oom_kill 0000000000000000000000000\n")
        self.put(self.proc / "stat", "cpu ::warning::REDACT\n")
        self.put(self.proc / "net/dev", "x\ny\nlo: 0\ninvalid\n")
        self.put(self.proc / "self/cgroup", "0::/../../bad\n")
        row = monitor.sample(self.proc, self.system)
        self.assertNotIn("REDACT", json.dumps(row))
        for key in ("cgroup", "cpuTicks", "netErrorsDrops"):
            self.assertIsNone(row[key])
        self.assertIsNone(row["vm"]["oom_kill"])
        self.assertEqual(row["vendor"], 0)

    def test_bounded_even_with_pipe_held_open(self):
        with (
            patch.object(monitor, "PERIOD", 0),
            patch.object(monitor, "MAX_ROWS", 4),
            self.assertRaises(TimeoutError),
        ):
            monitor.observe("fetch", self.evidence, self.pipe, self.output)
        self.assertEqual(len(self.output.getvalue().splitlines()), 4)
        self.assertFalse(
            any(
                json.loads(row[12:])["end"]
                for row in self.output.getvalue().splitlines()
            )
        )

    def test_noncanonical_path_phase_or_input_refused(self):
        link = self.root / "link"
        link.symlink_to(self.evidence)
        with self.assertRaises(ValueError):
            monitor.observe("run", link, self.pipe, self.output)
        with self.assertRaises(ValueError):
            monitor.observe("invalid", self.evidence, self.pipe, self.output)
        with open(os.devnull, "rb") as file, self.assertRaises(ValueError):
            monitor.observe("run", self.evidence, file.fileno(), self.output)
        self.assertFalse(any(self.evidence.iterdir()))

    def test_terminal_row_and_exclusive_output(self):
        self.stop()
        monitor.observe("fetch", self.evidence, self.pipe, self.output)
        before = self.output.getvalue()
        with self.assertRaises(FileExistsError):
            monitor.observe("fetch", self.evidence, self.pipe, self.output)
        self.assertEqual(before, self.output.getvalue())
        payload = [json.loads(row[12:]) for row in before.splitlines()]
        self.assertEqual([row["end"] for row in payload], [False, True])
        self.assertGreaterEqual(payload[1]["uptimeNs"], payload[0]["uptimeNs"])
        self.assertGreater(payload[0]["unixNs"], 0)

    def test_records_cannot_exceed_byte_limit(self):
        self.stop()
        with patch.object(monitor, "MAX_BYTES", 8), self.assertRaises(ValueError):
            monitor.observe("run", self.evidence, self.pipe, self.output)
        self.assertEqual(self.output.getvalue(), b"")
        self.assertEqual((self.evidence / "host-run.jsonl").read_bytes(), b"")

    def test_reject_inherited_environment_before_opening_files(self):
        with (
            patch.dict(os.environ, {"OUTER_ONLY": "synthetic"}, clear=True),
            patch.object(sys, "argv", ["telemetry.py", "run"]),
            patch.object(monitor, "observe") as start,
        ):
            self.assertEqual(monitor.main(), 2)
            start.assert_not_called()

    def workflow(self, phase, code):
        # Run only this reviewed fixture. Never use workflow text as shell input.
        body = (
            "exec 9> >(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "
            f"/usr/bin/python3 -IBS toolchain/trials/telemetry.py {phase})\n"
            "sampler=$!\n"
            'trap \'code=$?; exec 9>&-; wait "$sampler" || echo "Host sampler unavailable";'
            ' exit "$code"\' EXIT\n'
            f"python3 -IB toolchain/trials/worker.py {phase} 9>&-"
        )
        workflow = (monitor.ROOT / ".github/workflows/study.yml").read_text()
        self.assertIn(body.replace("\n", "\n          "), workflow)
        folder = self.root / "toolchain/trials"
        folder.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / "telemetry.py", folder / "telemetry.py")
        self.put(
            folder / "worker.py",
            "import os,sys\n"
            "assert not os.path.exists('/proc/self/fd/9')\n"
            "assert os.environ['OUTER_ONLY']=='synthetic'\n"
            "print('inert-child')\n"
            "sys.exit(int(os.environ['STATUS']))\n",
        )
        proc = subprocess.run(
            ["/bin/bash", "-e", "-c", body],
            cwd=self.root,
            env={
                "PATH": "/usr/bin:/bin",
                "STATUS": str(code),
                "OUTER_ONLY": "synthetic",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, code)
        self.assertEqual(proc.stderr, b"")
        self.assertIn(b"inert-child\n", proc.stdout)
        self.assertNotIn(b"synthetic", proc.stdout)
        self.output = io.BytesIO(proc.stdout.replace(b"inert-child\n", b""))
        return proc.stdout

    def test_host_workflow_preserves_exits_and_private_descriptor(self):
        for phase in monitor.PHASES:
            for code in (0, 2, 3, 4, 5, 6, 124):
                with self.subTest(phase=phase, code=code):
                    self.workflow(phase, code)
                    rows = self.records(phase)
                    self.assertTrue(rows[-1]["end"])
                    self.assertEqual([r["seq"] for r in rows], list(range(len(rows))))
                    (self.evidence / f"host-{phase}.jsonl").unlink()

    def test_unavailable_sampler_cannot_overwrite_or_mask_failure(self):
        marker = self.evidence / "host-run.jsonl"
        marker.write_bytes(b"untouched\n")
        for code in (0, 6):
            log = self.workflow("run", code)
            self.assertIn(b"Host sampler unavailable", log)
            self.assertEqual(marker.read_bytes(), b"untouched\n")


if __name__ == "__main__":
    unittest.main()
