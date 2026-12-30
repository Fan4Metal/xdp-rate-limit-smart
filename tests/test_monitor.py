import json
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest

from src.xdp_rate_daemon import LOG, Config, Rate, XdpRateDaemon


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
        self.addCleanup(lambda: d.close_control(self.directory))
        d.prev_ip = {}
        d.last_export_error = None
        d.monitor_path = None
        d.pause_ends_ns = d.pause_until = d.cleared = None
        d.config_path = self.directory / "config.json"
        d.config_mtime = 0
        d.sync_whitelist = d.sync_udp_limit = lambda: None

    def ask(self, *requests):
        """Send requests to the socket and return what one tick logs about them."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            for text in requests:
                client.sendto(text, str(self.directory / "eth0.sock"))
        with self.assertLogs("xdp-rate-limit", level="INFO") as logs:
            LOG.info("tick")
            self.daemon.serve_requests(self.directory)
        return [r.getMessage() for r in logs.records[1:]]

    def publish(self):
        rates = [Rate(b"", f"192.0.2.{i}", 1, 200, 125000, 200) for i in range(150)]
        self.daemon.export_monitor(1, rates, 1, (5, 800), (12, 4000), (11, 3500), self.directory)

    def test_snapshot(self):
        self.publish()
        data = json.loads(self.path.read_bytes())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(data["pass"], [5, 800])
        self.assertEqual(data["drop"], [12, 4000])
        self.assertEqual(data["drop_oversize"], [11, 3500])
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
        self.assertEqual((len(data["banned_ips"]), data["banned_ips"][:2]), (151, ["10.1.0.1", "10.0.0.149"]))
        self.assertEqual(self.daemon.banned_ips(3), data["banned_ips"][:3])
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
        d.serve_requests(self.directory)
        self.assertFalse(sock.exists())
        d.config.monitor_unban = True
        d.serve_requests(self.directory)
        self.assertEqual(sock.stat().st_mode & 0o777, 0o660)
        self.assertEqual(self.ask(b"", b"\xff", b"unban", b"unban 192.0.2.1 x", b"ban 192.0.2.2", b"unban 192.0.2.300",
                                  b"unban 192.0.2.9", b"unban ../eth0", b"pause 60", b'set {"ban_seconds": 60}',
                                  b"unban 192.0.2.1"),
                         ["UNBAN 192.0.2.1 (requested by the monitoring panel)"])
        self.assertEqual((list(d.known_bans), list(d.blacklist), d.ban_info), ([second], [second], {}))
        self.assertFalse(d.config_path.exists())
        self.publish()
        self.assertIsNone(json.loads(self.path.read_bytes())["cleared"])
        d.known_bans[first] = d.blacklist[first] = 0
        d.ban_info = {first: (5.0, "smart-global", 1, 1)}
        self.assertEqual(self.ask(b"unban ALL", b"unban all x", b"unban all"),
                         ["UNBAN all, 2 addresses (requested by the monitoring panel)"])
        self.assertEqual((d.known_bans, d.blacklist, d.ban_info), ({}, {}, {}))
        self.publish()
        data = json.loads(self.path.read_bytes())
        self.assertEqual((data["bans"], data["banned_ips"], data["cleared"][1]), (0, [], 2))
        self.assertAlmostEqual(data["cleared"][0], time.time(), delta=2)
        # Without bans the request is confirmed as well.
        self.ask(b"unban all")
        self.assertEqual(d.cleared[1], 0)
        d.config.monitor_gid = None
        d.serve_requests(self.directory)
        self.assertFalse(sock.exists())

    def test_settings_requests(self):
        d = self.daemon
        stored = {"monitor_gid": os.getgid(), "monitor_config": True, "global_mbps_limit": 3.0, "smart_ban_min_mbps": .25,
                  "ban_seconds": 0, "whitelist": ["192.0.2.7"], "future_key": 1}
        d.config_path.write_text(json.dumps(stored))
        d.config_path.chmod(0o640)
        with self.assertLogs("xdp-rate-limit"):
            d.reload_config(force=True)
        d.serve_requests(self.directory)
        d.known_bans = {socket.inet_aton("192.0.2.1"): 0}
        before = d.config_path.read_bytes()
        for request in (b"set", b"set {", b"set []", b"set {}", b"set " + b"[" * 1000, b'set {"whitelist": []}',
                        b'set {"monitor_unban": true}', b'set {"dry_run": true}', b'set {"future_key": 2}',
                        b'set {"global_mbps_limit": "5"}', b'set {"global_mbps_limit": true}',
                        b'set {"global_mbps_limit": NaN}', b'set {"global_mbps_limit": Infinity}',
                        b'set {"global_mbps_limit": 0.1}', b'set {"global_mbps_limit": 0}',
                        b'set {"smart_ban_min_mbps": 0, "smart_ban_min_pps": 0}', b'set {"smart_ban_min_pps": 35}',
                        b'set {"smart_ban_min_ticks": 0}', b'set {"smart_ban_min_ticks": 2.5}',
                        b'set {"ban_seconds": 0}', b'set {"ban_seconds": 60.5}',
                        b'set {"global_mbps_limit": 5, "ban_seconds": 1}'):
            log = self.ask(request)
            self.assertEqual(len(log), 1, request)
            self.assertIn("rejected", log[0], request)
        self.assertEqual(self.ask(b"unban 192.0.2.1", b"unban all"), [])
        self.assertEqual(d.config_path.read_bytes(), before)

        # One change per tick, the next request waits.
        first = self.ask(b'set {"global_mbps_limit": 5, "smart_ban_min_mbps": 0, "smart_ban_min_pps": 350}',
                         b'set {"ban_seconds": 600}')
        self.assertTrue(any("Settings changed" in line for line in first), first)
        self.assertEqual((d.config.global_mbps_limit, d.config.smart_ban_min_pps, d.config.ban_seconds), (5, 350, 0))
        self.ask()
        self.assertEqual(json.loads(d.config_path.read_bytes()),
                         {**stored, "global_mbps_limit": 5, "smart_ban_min_mbps": 0, "smart_ban_min_pps": 350,
                          "ban_seconds": 600})
        self.assertEqual(d.config_path.stat().st_mode & 0o777, 0o640)
        self.publish()
        data = json.loads(self.path.read_bytes())
        self.assertEqual((data["unban"], data["config"], data["paused_until"]), (False, True, None))
        self.assertEqual(data["settings"], {
            "global_mbps_limit": 5, "global_pps_limit": 0, "smart_ban_min_mbps": 0, "smart_ban_min_pps": 350,
            "smart_ban_min_ticks": 1, "ban_seconds": 600, "smart_ban_urgent_factor": 20, "smart_global_enabled": True})
        self.assertEqual(data["limits"]["smart_ban_min_ticks"], [1, 60])

        # An edit in progress is not overwritten.
        for text in ("{", "[]", '{"interval_seconds": "1"}'):
            d.config_path.write_text(text)
            self.assertIn("rejected", self.ask(b'set {"ban_seconds": 900}')[0])
            self.assertEqual((d.config_path.read_text(), d.config.ban_seconds), (text, 600))
        self.assertEqual({p.name for p in self.directory.iterdir()}, {"config.json", "eth0.json", "eth0.sock"})

    def test_pause_requests(self):
        d = self.daemon
        d.config.monitor_config = True
        d.serve_requests(self.directory)
        self.assertEqual(self.ask(b"pause", b"pause -5", b"pause 3601", b"pause 1e3", b"pause 99999999", b"pause 0"), [])
        self.assertFalse(d.paused(time.monotonic_ns()))
        self.assertIn("PAUSED for 900s", self.ask(b"pause 900")[0])
        self.publish()
        self.assertAlmostEqual(json.loads(self.path.read_bytes())["paused_until"], time.time() + 900, delta=2)
        self.assertTrue(d.paused(time.monotonic_ns()))
        self.assertIn("RESUMED", self.ask(b"pause 0")[0])
        self.assertFalse(d.paused(time.monotonic_ns()))
        self.ask(b"pause 900")
        with self.assertLogs("xdp-rate-limit", level="WARNING"):
            self.assertFalse(d.paused(time.monotonic_ns() + 901 * 10**9))
        self.assertIsNone(d.pause_until)

    def test_unban_socket_trouble_is_not_fatal(self):
        self.daemon.config.monitor_unban = True
        (self.directory / "eth0.sock").mkdir()
        with self.assertLogs("xdp-rate-limit", level="WARNING") as logs:
            self.daemon.serve_requests(self.directory)
            self.daemon.serve_requests(self.directory)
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

    def test_invalid_flags(self):
        for flag in ("monitor_unban", "monitor_config"):
            self.path.write_text(json.dumps({flag: 1}))
            with self.assertRaises(ValueError):
                Config.from_json(self.path)

    def test_invalid_group(self):
        for value in (True, -1, 4294967295, "admin"):
            self.path.write_text(json.dumps({"monitor_gid": value}))
            with self.assertRaises(ValueError):
                Config.from_json(self.path)
