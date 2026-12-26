import contextlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from src import xdp_rate_daemon as daemon
from src.xdp_rate_daemon import Config, Rate, XdpRateDaemon

SECOND = 1_000_000_000


class FakeMap:
    def __init__(self, entries=()):
        self.data = dict(entries)

    def items(self, max_keys=0):
        return list(self.data.items())

    def lookup(self, key):
        return self.data.get(key)

    def update(self, key, value):
        self.data[key] = value

    def delete(self, key):
        self.data.pop(key, None)

    def close(self):
        pass


def key(ip):
    return socket.inet_aton(ip)


class UdpLimitTests(unittest.TestCase):
    def config(self, **settings):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text(json.dumps(settings))
            return Config.from_json(path)

    def written(self, config):
        d = XdpRateDaemon.__new__(XdpRateDaemon)
        d.config, d.udp_limit = config, FakeMap()
        d.sync_udp_limit()
        return struct.unpack("<4H", d.udp_limit.data[bytes(4)])

    def test_limit_reaches_the_filter(self):
        self.assertEqual(self.written(self.config())[2], 0)
        on = self.config(udp_max_payload=800, udp_max_payload_ports=[27960, 27963])
        self.assertEqual(self.written(on), (27960, 27963, 800, 0))
        self.assertEqual(self.written(self.config(udp_max_payload=800, dry_run=True))[2], 0)

    def test_bad_limits_are_rejected(self):
        for bad in ({"udp_max_payload": -1}, {"udp_max_payload": 65508}, {"udp_max_payload": True},
                    {"udp_max_payload": "800"}, {"udp_max_payload_ports": 27960},
                    {"udp_max_payload_ports": [27960]}, {"udp_max_payload_ports": [27965, 27960]},
                    {"udp_max_payload_ports": [0, 27960]}, {"udp_max_payload_ports": [27960, 65536]}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.config(**bad)

    def test_older_filter_without_the_map(self):
        d = XdpRateDaemon.__new__(XdpRateDaemon)
        d.config, d.udp_limit = Config(udp_max_payload=800), None
        with self.assertLogs("xdp-rate-limit", "WARNING"):
            d.sync_udp_limit()


class BanRuleTests(unittest.TestCase):
    def setUp(self):
        d = self.daemon = XdpRateDaemon.__new__(XdpRateDaemon)
        d.config = Config(global_mbps_limit=3, smart_ban_min_mbps=.25, smart_ban_min_ticks=3, ban_seconds=3000)
        d.blacklist = FakeMap()
        d.known_bans = {}
        d.smart_streak = {}
        d.ban_info = {}
        d.serve_requests = lambda: None
        d.pause_ends_ns = d.pause_until = None
        d.last_ban_sync_ns = d.last_summary_ns = 0
        d.prev_tick_ns = 1
        d.dropped_stats = d.udp_limit = None
        d.reload_config = lambda force: None
        d.export_monitor = lambda *args: None

    def tick(self, total, **mbps):
        """One tick with the given Mbps per source, named by the last octet."""
        rates = [Rate(key(f"192.0.2.{n[1:]}"), f"192.0.2.{n[1:]}", v, 0, 0, 0) for n, v in mbps.items()]
        self.daemon.read_global_rate = lambda elapsed: (total, 0)
        self.daemon.read_rates = lambda elapsed: rates
        with contextlib.suppress(AssertionError), self.assertLogs("xdp-rate-limit"):
            self.daemon.tick()
        return sorted(socket.inet_ntoa(k) for k in self.daemon.blacklist.data)

    def test_burst_is_forgiven_and_flood_is_banned(self):
        # A client back from a lost connection delivers its queue at once.
        self.assertEqual(self.tick(3.1, _1=2), [])
        self.assertEqual(self.tick(3.1, _1=.1, _2=2), [])
        self.assertEqual(self.tick(3.1, _1=2, _2=2), [])
        self.assertEqual(self.tick(3.1, _1=2, _2=2), ["192.0.2.2"])
        self.assertEqual(self.daemon.ban_info[key("192.0.2.2")][1:], ("smart-global", 2, 0))

    def test_noisy_source_is_banned_when_gate_opens(self):
        for _ in range(5):
            self.assertEqual(self.tick(1, _1=.5), [])
        self.assertEqual(self.tick(3.1, _1=.5, _2=2), ["192.0.2.1"])

    def test_heavy_flood_is_banned_at_once(self):
        self.assertEqual(self.tick(59, _1=2), [])
        self.assertEqual(self.tick(60, _2=2, _3=.1), ["192.0.2.2"])
        self.daemon.config.smart_ban_urgent_factor = 0
        self.assertEqual(self.tick(900, _4=2), ["192.0.2.2"])

    def test_old_behaviour_and_direct_limit_need_one_tick(self):
        self.daemon.config.per_ip_mbps_limit = 20
        self.assertEqual(self.tick(1, _1=25, _2=2), ["192.0.2.1"])
        self.daemon.config.smart_ban_min_ticks = 1
        self.assertEqual(self.tick(3.1, _2=2), ["192.0.2.1", "192.0.2.2"])

    def test_oversize_drops_are_counted_apart(self):
        d = self.daemon
        self.assertIsNone(d.read_oversize_rate(1))
        d.prev_oversize, d.dropped_stats = None, FakeMap()
        d.unpack_stats = lambda raw: struct.unpack("<QQ", raw)
        # A BPF program from before this counter has only the total.
        d.dropped_stats.update(bytes(4), struct.pack("<QQ", 9, 9))
        self.assertIsNone(d.read_oversize_rate(1))
        second = struct.pack("<I", 1)
        d.dropped_stats.update(second, struct.pack("<QQ", 1000, 10))
        self.assertEqual(d.read_oversize_rate(1), (0, 0))
        d.dropped_stats.update(second, struct.pack("<QQ", 251000, 210))
        self.assertEqual(d.read_oversize_rate(2), (1, 100))

    def test_pause_makes_no_new_bans(self):
        self.daemon.config.per_ip_mbps_limit = 20
        self.assertEqual(self.tick(90, _1=2), ["192.0.2.1"])
        self.daemon.pause_ends_ns = time.monotonic_ns() + 60 * SECOND
        self.assertEqual(self.tick(90, _2=2, _3=25), ["192.0.2.1"])
        self.assertEqual(list(self.daemon.known_bans), [key("192.0.2.1")])
        self.daemon.pause_ends_ns = time.monotonic_ns()
        self.assertEqual(self.tick(90, _2=2), ["192.0.2.1", "192.0.2.2"])
        self.assertIsNone(self.daemon.pause_ends_ns)

    def test_manual_removal_is_noticed(self):
        self.daemon.known_bans = {key("192.0.2.1"): 9000 * SECOND, key("192.0.2.2"): 9000 * SECOND}
        self.daemon.blacklist.update(key("192.0.2.2"), b"")
        with self.assertLogs("xdp-rate-limit", level="INFO") as logs:
            self.daemon.forget_removed_bans(10 * SECOND)
        self.assertEqual([r.getMessage() for r in logs.records], ["UNBAN 192.0.2.1 (removed manually)"])
        self.assertEqual(list(self.daemon.known_bans), [key("192.0.2.2")])
        self.daemon.blacklist.data.clear()
        self.daemon.forget_removed_bans(11 * SECOND)
        self.daemon.config.dry_run = True
        self.daemon.forget_removed_bans(99 * SECOND)
        self.assertEqual(len(self.daemon.known_bans), 1)

    def test_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text("{}")
            self.assertEqual(Config.from_json(path).smart_ban_min_ticks, 1)
            for value in (-1, .5):
                path.write_text(json.dumps({"smart_ban_urgent_factor": value}))
                with self.assertRaises(ValueError):
                    Config.from_json(path)
            for value in (0, -1, 1.5, True, "3"):
                path.write_text(json.dumps({"smart_ban_min_ticks": value}))
                with self.assertRaises(ValueError):
                    Config.from_json(path)


class BansCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        now = time.monotonic_ns()
        def value(seconds):
            return struct.pack("<Q", now + seconds * SECOND if seconds else 0)
        self.maps = {"eth0": FakeMap({key("192.0.2.1"): value(125), key("192.0.2.2"): value(0),
                                      key("192.0.2.3"): value(-1)}),
                     "eth1": FakeMap({key("192.0.2.1"): value(600)})}
        for name in self.maps:
            (self.base / name).mkdir()
            (self.base / name / "blacklist_map").touch()
        for target, new in (("BpfMap", lambda path, *sizes: self.maps[path.parent.name]),):
            change = patch.object(daemon, target, new)
            change.start()
            self.addCleanup(change.stop)
        root = patch.object(os, "geteuid", lambda: 0, create=True)
        root.start()
        self.addCleanup(root.stop)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = daemon.bans_main(list(argv), self.base)
        return code, out.getvalue().splitlines(), err.getvalue().strip()

    def test_list(self):
        code, lines, _ = self.run_command()
        self.assertEqual((code, [line.split()[:2] for line in lines]),
                         (0, [["eth0", "192.0.2.1"], ["eth0", "192.0.2.2"], ["eth1", "192.0.2.1"]]))
        self.assertRegex(lines[0], r"2m 0[0-9]s left$")
        self.assertRegex(lines[1], r"permanent$")
        self.assertEqual(len(self.run_command("-i", "eth1")[1]), 1)
        self.assertEqual(self.run_command("-i", "eth7"), (1, [], "The filter is not running on eth7"))

    def test_remove(self):
        self.assertEqual(self.run_command("remove", "192.0.2.1", "192.0.2.9"),
                         (1, ["eth0: removed the ban of 192.0.2.1", "eth1: removed the ban of 192.0.2.1"],
                          "192.0.2.9 is not banned"))
        self.assertNotIn(key("192.0.2.1"), self.maps["eth0"].data)
        self.assertEqual(self.run_command("remove", "--all"), (0, ["eth0: removed the ban of 192.0.2.2"], ""))
        self.assertEqual(self.run_command(), (0, ["No active bans"], ""))
        for wrong in (["remove"], ["remove", "--all", "192.0.2.1"], ["remove", "host"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                daemon.bans_main(wrong, self.base)
