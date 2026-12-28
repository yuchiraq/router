"""Fixture tests. Never call systemctl or access host configuration."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "deploy" / "router-local-audit.py"
spec = importlib.util.spec_from_file_location("local_audit", path)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class AuditTest(unittest.TestCase):
    def parse(self, tool, payload):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        with patch.object(audit, "read_file", return_value=(payload, 42)):
            result = audit.report(tool, None)
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertNotIn("<", json.dumps(result))
        return result

    def test_lynis_service_record_and_distinct_settings(self):
        sample = (b"suggestion[]=LYNIS|Example|-|-|\n"
                  b"suggestion[]=SSH-7408|Example|MaxSessions (set 10 to 2)|-|\n"
                  b"suggestion[]=SSH-7408|Example|X11Forwarding (set yes to no)|-|\n")
        report = self.parse("lynis", sample)
        self.assertEqual(len(report["findings"]), 3)
        self.assertNotIn("set 10", str(report))

    def test_lynis(self):
        data = (b"hostname=SECRET\nsuggestion[]=SSH-7408|Private SECRET|path|-|\n"
                b"warning[]=SSH-7408|<script>|SECRET|-|\nhardening_index=87\n")
        res = self.parse("lynis", data)
        self.assertEqual(res["score"], 87)
        self.assertEqual(res["findings"][0]["id"], "SSH-7408")
        self.assertEqual(res["findings"][0]["level"], "medium")
        self.assertEqual(len(res["findings"]), 1)
        many = b"".join(f"suggestion[]=FILE-{n}|SECRET|\n".encode() for n in range(1000, 1100))
        res = self.parse("lynis", many + b"warning[]=SSH-7408|SECRET|\n")
        self.assertTrue(res["truncated"])
        self.assertEqual(len(res["findings"]), 64)
        self.assertEqual(res["findings"][0]["id"], "SSH-7408")
        self.assertEqual(self.parse("lynis", b"hardening_index=0")["score"], 0)

    def test_ssh_report(self):
        raw = {"target": "SECRET", "banner": {"raw": "SECRET"},
               "kex": [{"algorithm": "SECRET", "notes": {"warn": ["SECRET"]}}],
               "key": [{"algorithm": "SECRET", "notes": {"fail": ["<html>"]}}],
               "enc": [{"algorithm": "SECRET", "notes": {"info": ["fine"]}}],
               "recommendations": {"warning": {"del": {"mac": [{"name": "SECRET"}]}}}}
        res = self.parse("ssh-audit", raw)
        self.assertEqual([x["id"] for x in res["findings"]], ["ssh-key", "ssh-kex", "ssh-mac"])
        self.assertEqual(self.parse("ssh-audit", {"passed": True})["state"], "ok")
        self.assertEqual(self.parse("ssh-audit", {"passed": False})["findings"][0]["id"], "ssh-policy")

    def test_testssl_flat_and_pretty(self):
        rows = [{"id": "TLS1_1", "severity": "HIGH", "finding": "SECRET"},
                {"id": "TLS1_3", "severity": "OK", "ip": "SECRET"},
                {"id": "cert_expirationStatus", "severity": "MEDIUM", "finding": "<img>"},
                {"id": "cipher_SECRET", "severity": "LOW", "ip": "SECRET"},
                {"id": "SECRET", "severity": "HIGH"}]
        flat = self.parse("testssl", rows)
        pretty = self.parse("testssl", {"scanResult": [{"targetHost": "SECRET",
                            "protocols": rows[:2], "serverDefaults": rows[2:]}]})
        self.assertEqual(pretty, flat)
        self.assertEqual([x["id"] for x in flat["findings"]],
                         ["tls-TLS1_1", "tls-certificate", "tls-ciphers"])
        self.assertEqual(self.parse("testssl", [{"id": "error", "severity": "WARN"}])
                         ["findings"][0]["id"], "tls-report")

    def test_reject_malformed_and_reports_without_configuration(self):
        for tool, data in [("lynis", b"hardening_index=101"), ("lynis", b"warning[]=<html>|"),
                           ("ssh-audit", {"key": [1]}), ("ssh-audit", []),
                           ("testssl", {"scanResult": []}), ("testssl", [{"id": "SECRET", "severity": "HIGH"}]),
                           ("testssl", [False]), ("testssl", b"{"), ("lynis", b"\xff\n")]:
            result = self.parse(tool, data)
            self.assertEqual(result["state"], "invalid")
            self.assertFalse(result["findings"])
        for error, state in [(FileNotFoundError(), "unavailable"), (PermissionError(), "unreadable"),
                             (OverflowError(), "too_large")]:
            with patch.object(audit, "read_file", side_effect=error):
                self.assertEqual(audit.report("testssl", None)["state"], state)

    def test_local_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tcp = Path(tmp) / "tcp"
            tcp6 = Path(tmp) / "tcp6"
            header = "sl local_address rem_address st\n"
            line = "1: 0100007F:01BB 00000000:0000 0A\n"
            tcp.write_text(header + line + line + "2: 00000000:0016 00000000:0000 01\n")
            with patch.object(audit, "TCP", tcp), patch.object(audit, "TCP6", tcp6):
                result = audit.ports()
                self.assertEqual(result, {"tcp/443": audit.digest(b"0100007F")})
                tcp6.write_text(header + "3: " + "0" * 32 + ":01BB " + "0" * 32 + ":0000 0A\n")
                self.assertNotEqual(audit.ports()["tcp/443"], result["tcp/443"])
                tcp.write_text("invalid\n")
                with self.assertRaises(ValueError):
                    audit.ports()

    def test_running_services(self):
        with patch.object(audit.subprocess, "run") as query:
            query.return_value.stdout = (b"app.service loaded active running SECRET\n"
                                         b"app@SECRET.service loaded active running Instance\n")
            self.assertEqual(set(audit.services()), {"app.service", "app@.service"})
            query.return_value.stdout = b""
            with self.assertRaises(ValueError):
                audit.services()

    def test_only_public_leaf(self):
        leaf = b"0public"
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(leaf) + b"\n-----END CERTIFICATE-----\n"
        self.assertEqual(audit.cert_digest(b"SECRET\n" + pem + pem), audit.digest(leaf))
        self.assertEqual(audit.cert_digest(b"new private material\n" + pem), audit.digest(leaf))
        for filename in ["example.org", "example.org+rsa"]:
            self.assertTrue(audit.cert_name(filename))
        for filename in ["acme_account+key", "127.0.0.1", "site.example+token", "bad./name"]:
            self.assertFalse(audit.cert_name(filename))

    @unittest.skipUnless(os.name == "posix", "Linux file descriptors")
    def test_file_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "source"
            target.write_bytes(b"SECRET")
            (base / "link").symlink_to(target)
            os.mkfifo(base / "pipe")
            for path in [base / "link", base / "pipe", base]:
                self.assertEqual(audit.report("lynis", path)["state"], "unreadable")
            with self.assertRaises(OverflowError):
                audit.read_file(target, 5)
            with patch.object(audit, "SSH", base):
                (base / "sshd_config").write_bytes(b"sample")
                (base / "sshd_config.d").mkdir()
                (base / "sshd_config.d/01.conf").write_bytes(b"config")
                (base / "sshd_config.d/02.bak").write_bytes(b"backup")
                self.assertEqual(audit.ssh_files(), {"sshd_config": audit.digest(b"sample"),
                                 "sshd_config.d/01.conf": audit.digest(b"config")})

    def test_group_errors_omit_data(self):
        def bad_source():
            raise OSError("SECRET")
        with patch.object(audit, "GROUPS", {"bad": bad_source, "empty": lambda: {}}), \
                patch.object(audit, "REPORTS", {}):
            snapshot = audit.snapshot()
            self.assertEqual(snapshot["groups"], {"empty": {}})
            self.assertEqual(snapshot["missing"], ["bad"])
            self.assertNotIn("SECRET", json.dumps(snapshot))


if __name__ == "__main__":
    unittest.main()
