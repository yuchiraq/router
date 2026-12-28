"""Fixture-only tests for the local status writer. No root privileges required."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "deploy" / "router-protection.py"
spec = importlib.util.spec_from_file_location("protection", path)
protection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(protection)


class ProtectionTest(unittest.TestCase):
    def test_jail(self):
        def query(*args):
            return {
                "sshd": ("Currently failed:\t3\nTotal failed:\t18\n"
                         "Currently banned:\t2\nTotal banned:\t9\nBanned IP list: never export"),
                "maxretry": "5", "findtime": "600", "bantime": "3600",
                "--with-time": ("192.0.2.4  2026-03-16 17:05:12 + 3600 = 2026-03-16 18:05:12\n"
                                "2001:db8::1  unsupported format\n"
                                "error details\nfe80::100%eth0\n")
            }[args[-1]]

        with patch.object(protection, "query", query):
            data = protection.ssh_status()
        self.assertTrue(data["complete"])
        self.assertEqual(data["maxretry"], 5)
        self.assertEqual(data["failed"], 3)
        self.assertEqual(data["totalFailed"], 18)
        self.assertTrue(data["bans"][0]["until"].startswith("2026-03-16T18:05:12"))
        self.assertEqual(data["bans"][1], {"ip": "2001:db8::1"})
        self.assertNotIn("never export", json.dumps(data))
        with patch.object(protection, "query", return_value=""):
            self.assertIsNone(protection.ssh_status())

    def test_systemd_oneshot_and_package_scope(self):
        def query(*args, **kwargs):
            if args[0].endswith("dpkg-query"):
                return "ufw ii 1.0\nfail2ban rc 1.0\nother ii 3.0"
            if args[0].endswith("systemctl"):
                return "Id=ufw.service\nActiveState=active\nLoadState=loaded"
            return "Status: inactive"

        with patch.object(protection, "query", query):
            tools = protection.inventory()
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["state"], "inactive")

    @unittest.skipUnless(hasattr(os, "fchmod"), "requires Unix file permissions")
    def test_snapshot_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with patch.object(protection, "DIRECTORY", directory), patch.object(protection, "inventory", return_value=[]):
                protection.main()
                protection.main()
                snapshot = directory / "status.json"
                self.assertEqual(list(directory.iterdir()), [snapshot])
                self.assertEqual(snapshot.stat().st_mode & 0o777, 0o640)
                self.assertIsNone(json.loads(snapshot.read_text())["ssh"])


if __name__ == "__main__":
    unittest.main()
