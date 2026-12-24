import json
import os
from pathlib import Path
import socket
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
        d.ban_info = {}
        d.control = d.control_gid = d.last_control_error = None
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

    def test_banned_list(self):
        now = time.monotonic_ns()
        self.daemon.known_bans = {bytes([10, 0, i // 256, i % 256]): now + 60 * 10**9 for i in range(150)}
        self.daemon.known_bans[b"\x0a\x01\x00\x01"] = 0
        self.daemon.ban_info = {b"\x0a\x01\x00\x01": (5.0, "smart-global", 2.049, 3258)}
        self.publish()
        data = json.loads(self.path.read_bytes())
        self.assertEqual((data["bans"], len(data["banned"]), data["unban"]), (151, 100, False))
        self.assertEqual(data["banned"][0], {"ip": "10.1.0.1", "since": 5.0, "reason": "smart-global",
                                             "mbps": 2.049, "pps": 3258, "until": None})
        self.assertEqual((data["banned"][1]["ip"], data["banned"][1]["since"]), ("10.0.0.149", None))
        self.assertAlmostEqual(data["banned"][1]["until"], time.time() + 60, delta=2)

    def test_unban_requests(self):
        class Blacklist(dict):
            def delete(self, key):
                self.pop(key, None)
        d, sock = self.daemon, self.directory / "eth0.sock"
        first, second = socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2")
        d.known_bans = {first: 0, second: 0}
        d.ban_info = {first: (5.0, "smart-global", 1, 1)}
        d.blacklist = Blacklist(d.known_bans)
        d.serve_unban(self.directory)
        self.assertFalse(sock.exists())
        d.config.monitor_unban = True
        d.serve_unban(self.directory)
        self.assertEqual(sock.stat().st_mode & 0o777, 0o660)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            for text in (b"", b"\xff", b"unban", b"unban 192.0.2.1 x", b"ban 192.0.2.2", b"unban 192.0.2.300",
                         b"unban 192.0.2.9", b"unban ../eth0", b"unban 192.0.2.1"):
                client.sendto(text, str(sock))
            with self.assertLogs("xdp-rate-limit", level="INFO") as logs:
                d.serve_unban(self.directory)
        self.assertEqual([r.getMessage() for r in logs.records],
                         ["UNBAN 192.0.2.1 (requested by the monitoring panel)"])
        self.assertEqual((list(d.known_bans), list(d.blacklist), d.ban_info), ([second], [second], {}))
        d.config.monitor_gid = None
        d.serve_unban(self.directory)
        self.assertFalse(sock.exists())

    def test_unban_socket_trouble_is_not_fatal(self):
        self.daemon.config.monitor_unban = True
        (self.directory / "eth0.sock").mkdir()
        with self.assertLogs("xdp-rate-limit", level="WARNING") as logs:
            self.daemon.serve_unban(self.directory)
            self.daemon.serve_unban(self.directory)
        self.assertEqual(len(logs.records), 1)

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

    def test_invalid_unban_flag(self):
        self.path.write_text('{"monitor_unban": 1}')
        with self.assertRaises(ValueError):
            Config.from_json(self.path)

    def test_invalid_group(self):
        for value in (True, -1, 4294967295, "admin"):
            self.path.write_text(json.dumps({"monitor_gid": value}))
            with self.assertRaises(ValueError):
                Config.from_json(self.path)
