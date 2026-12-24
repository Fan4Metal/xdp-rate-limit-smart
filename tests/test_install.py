import json
from pathlib import Path
import tempfile
import unittest

from src.install_config import configure
from src.xdp_rate_daemon import Config


class InstallationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "config.json"
        self.template = Path(__file__).resolve().parents[1] / "etc/config.json"

    def test_clean_install(self):
        self.assertTrue(configure(self.path, self.template, "192.0.2.1"))
        cfg = Config.from_json(self.path)
        self.assertIsNone(cfg.monitor_gid)
        self.assertIn("192.0.2.1", cfg.whitelist)
        self.assertFalse(configure(self.path, self.template, "192.0.2.2"))
        self.assertNotIn("192.0.2.2", Config.from_json(self.path).whitelist)

    def test_upgrade(self):
        for extra in ({}, {"monitor_gid": None}, {"monitor_gid": 1000}, {"monitor_gid": 3210}):
            old = dict(extra, whitelist=["192.0.2.5"], global_mbps_limit=97, dry_run=True)
            self.path.write_text(json.dumps(old))
            self.path.chmod(0o640)
            self.assertTrue(configure(self.path, self.template, "192.0.2.99"))
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
            merged = json.loads(self.path.read_bytes())
            self.assertEqual(merged["monitor_gid"], extra.get("monitor_gid"))
            self.assertEqual({k: merged[k] for k in old}, old)
            self.assertFalse(configure(self.path, self.template))

    def test_bad_config_is_not_rewritten(self):
        for original in ("{", '{"monitor_gid": false}', '{"interval_seconds": 0}'):
            self.path.write_text(original)
            with self.assertRaises(ValueError):
                configure(self.path, self.template)
            self.assertEqual(self.path.read_text(), original)
