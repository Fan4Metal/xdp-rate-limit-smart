import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from src.xdp_rate_daemon import Config, Rate, XdpRateDaemon


@unittest.skipUnless(hasattr(os, "fchown"), "Linux snapshot permissions")
class ExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.path = self.directory / "eth0.json"
        d = self.daemon = XdpRateDaemon.__new__(XdpRateDaemon)
        d.config = Config(monitor_gid=os.getgid())
        d.iface = "eth0"
        d.prev_tick_ns = time.monotonic_ns()
        d.dropped_stats = object()
        d.known_bans = {b"test": 0}
        d.prev_ip = {}
        d.last_export_error = None
        d.monitor_path = None

    def publish(self):
        rates = [Rate(b"", f"192.0.2.{i}", 1, 200, 125000, 200) for i in range(150)]
        self.daemon.export_monitor(1, rates, 1, (5, 800), (12, 4000), self.directory)

    def test_snapshot(self):
        self.publish()
        data = json.loads(self.path.read_bytes())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(data["pass"], [5, 800])
        self.assertEqual(data["drop"], [12, 4000])
        self.assertEqual(data["active_sources"], 150)
        self.assertEqual(len(data["sources"]), 128)
        self.daemon.dropped_stats = None
        self.publish()
        self.assertIsNone(json.loads(self.path.read_bytes())["drop"])
        self.assertEqual(list(self.directory.iterdir()), [self.path])
        self.daemon.config.monitor_gid = None
        self.publish()
        self.assertFalse(self.path.exists())

    def test_optional_and_nonfatal(self):
        self.daemon.config.monitor_gid = None
        self.publish()
        self.assertFalse(self.path.exists())
        self.daemon.config.monitor_gid = os.getgid()
        self.path.mkdir()
        with self.assertLogs("xdp-rate-limit", level="WARNING") as logs:
            self.publish()
            self.publish()
        self.assertEqual(len(logs.records), 1)
        self.assertTrue(self.path.is_dir())
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_invalid_group(self):
        for value in (True, -1, 4294967295, "admin"):
            self.path.write_text(json.dumps({"monitor_gid": value}))
            with self.assertRaises(ValueError):
                Config.from_json(self.path)
