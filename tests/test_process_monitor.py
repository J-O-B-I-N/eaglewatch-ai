import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import psutil

from monitoring import process_monitor


class FakeProcess:
    """Record calls and optionally fail at one step, like a real process."""

    def __init__(self, pid, log, cpu=0.0, memory=1024 * 1024,
                 fail_at=None, error=None, running=True):
        self.pid = pid
        self.log = log
        self.cpu = cpu
        self.memory = memory
        self.fail_at = fail_at
        self.error = error or psutil.NoSuchProcess(pid)
        self.running = running
        self.readings = 0

    def cpu_percent(self, interval=None):
        if interval is not None:
            raise AssertionError("Each process must not wait on its own.")
        self.readings += 1
        step = "start" if self.readings == 1 else "collect"
        self.log.append((step, self.pid))
        if self.fail_at == step:
            raise self.error
        # psutil's first reading is always a meaningless 0.0.
        return 0.0 if self.readings == 1 else self.cpu

    def is_running(self):
        return self.running

    def as_dict(self, attrs):
        if self.fail_at == "details":
            raise self.error
        memory = None if self.memory is None else SimpleNamespace(rss=self.memory)
        values = {
            "pid": self.pid, "name": f"process-{self.pid}",
            "username": "demo", "status": "running", "memory_info": memory,
        }
        return {name: values[name] for name in attrs}


class ScanProcessesTests(unittest.TestCase):
    def setUp(self):
        self.log = []

    def scan(self, *processes):
        with (
            patch.object(
                process_monitor.psutil, "process_iter", return_value=processes
            ),
            patch.object(
                process_monitor.time, "sleep",
                side_effect=lambda seconds: self.log.append(("wait", seconds)),
            ),
        ):
            return process_monitor.scan_processes()

    def test_all_measurements_share_one_wait(self):
        self.scan(*(FakeProcess(pid, self.log) for pid in (1, 2, 3)))
        self.assertEqual(self.log, [
            ("start", 1), ("start", 2), ("start", 3),
            ("wait", process_monitor.CPU_SAMPLE_SECONDS),
            ("collect", 1), ("collect", 2), ("collect", 3),
        ])

    def test_report_fields_and_second_cpu_reading_are_used(self):
        results = self.scan(
            FakeProcess(7, self.log, cpu=85.5, memory=3 * 1024 * 1024)
        )
        self.assertEqual(results, [{
            "pid": 7, "name": "process-7", "username": "demo",
            "status": "running", "memory_mb": 3.0, "cpu_percent": 85.5,
        }])

    def test_unavailable_memory_is_reported_as_zero(self):
        results = self.scan(FakeProcess(7, self.log, memory=None))
        self.assertEqual(results[0]["memory_mb"], 0)

    def test_vanished_or_denied_processes_do_not_stop_the_scan(self):
        for step in ("start", "collect", "details"):
            for error in (
                psutil.NoSuchProcess(2),
                psutil.ZombieProcess(2),
                psutil.AccessDenied(2),
            ):
                with self.subTest(step=step, error=type(error).__name__):
                    results = self.scan(
                        FakeProcess(1, self.log),
                        FakeProcess(2, self.log, fail_at=step, error=error),
                        FakeProcess(3, self.log),
                    )
                    self.assertEqual([p["pid"] for p in results], [1, 3])

    def test_ended_process_or_reused_pid_is_skipped(self):
        results = self.scan(
            FakeProcess(1, self.log, running=False), FakeProcess(2, self.log)
        )
        self.assertEqual([p["pid"] for p in results], [2])


class RealProcessTests(unittest.TestCase):
    def test_busy_and_idle_processes_are_told_apart(self):
        commands = ("while True: pass", "import time; time.sleep(60)")
        children = [
            subprocess.Popen([sys.executable, "-c", command])
            for command in commands
        ]
        try:
            with patch.object(
                process_monitor.psutil, "process_iter",
                return_value=[psutil.Process(child.pid) for child in children],
            ):
                busy, idle = process_monitor.scan_processes()
        finally:
            for child in children:
                child.kill()
                child.wait()

        self.assertEqual([busy["pid"], idle["pid"]],
                         [child.pid for child in children])
        # Generous margins keep this reliable on a loaded machine.
        self.assertGreater(busy["cpu_percent"], 20)
        self.assertGreater(busy["cpu_percent"], idle["cpu_percent"])


if __name__ == "__main__":
    unittest.main()
