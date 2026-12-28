"""Fixture-only tests for the Go dependency runner, without tools or external I/O."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "deploy" / "router-go-health.py"
spec = importlib.util.spec_from_file_location("go_health", path)
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)


def event(kind, fields):
    return json.dumps({kind: fields}, indent=2)


def header(mode):
    return (event("config", {"protocol_version": "v1.0.0", "go_version": "go1.27",
                             "scan_level": "symbol", "scan_mode": mode,
                             "db_last_modified": "2026-01-01T00:00:00Z"}) +
            "\n" + event("SBOM", {"go_version": "go1.26.1", "modules": [{"path": "stdlib"}]}))


def advisory(number):
    return event("osv", {"id": "GO-2026-" + str(number), "aliases": ["GHSA-ignore", "CVE-2026-1234"],
                         "details": "private text"})


def report(number, package="", function=""):
    return event("finding", {"osv": "GO-2026-" + str(number), "fixed_version": "v1.26.2",
                             "trace": [{"module": "stdlib", "version": "v1.26.1",
                                        "function": function, "package": package,
                                        "position": {"filename": "private.go"}}]})


class GoHealthTest(unittest.TestCase):
    def test_source(self):
        # Findings can precede their OSV. An OSV without a finding is ignored.
        stream = (header("source") + advisory(9999) + report(1001, "net/http", "privateSymbol")
                  + report(1001) + report(1001, "net/http") + advisory(1001)
                  + advisory(1002) + report(1002, "net") + advisory(1003) + report(1003))
        data = health.parse(stream, "source")
        self.assertEqual(data["goVersion"], "go1.26.1")
        self.assertEqual(data["dbModified"], "2026-01-01T00:00:00+00:00")
        self.assertEqual([f["level"] for f in data["findings"]], ["reachable", "imported", "module"])
        self.assertEqual(data["findings"][0], {
            "id": "GO-2026-1001", "cves": ["CVE-2026-1234"], "component": "stdlib",
            "version": "v1.26.1", "fixed": "v1.26.2", "package": "net/http", "level": "reachable"})
        self.assertNotIn("private", json.dumps(data))

    def test_binary(self):
        stream = header("binary") + advisory(1001) + report(1001, "net/http", "Serve")
        result = health.parse(stream, "binary")
        self.assertEqual(result["findings"][0]["level"], "symbol")
        result = health.parse(stream, "binary", symbols=False)
        self.assertEqual(result["findings"][0]["level"], "module")
        self.assertEqual(result["findings"][0]["package"], "")

    def test_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fixture"
            data = bytearray(128)
            data[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<Q", data, 40, 64)
            struct.pack_into("<HH", data, 58, 64, 1)
            binary.write_bytes(data)
            self.assertFalse(health.symbols_available(binary))
            struct.pack_into("<I", data, 68, 2)
            binary.write_bytes(data)
            self.assertTrue(health.symbols_available(binary))

    def test_partial_reports(self):
        for stream in ("", "{}", header("binary"), header("source") + "{",
                       header("source") + report(1001), header("source") + event("finding", {"trace": []})):
            with patch.object(health, "target"), patch.object(health, "run_tool", return_value=stream):
                result = health.check("source", "/ignored")
            self.assertEqual(result["error"], "invalid_output")

    @unittest.skipUnless(os.name == "posix", "Linux file modes")
    def test_missing_paths(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(health, "run_tool") as run:
            self.assertEqual(health.check("source", tmp)["error"], "go_mod_missing")
            self.assertEqual(health.check("binary", tmp)["error"], "binary_missing")
            self.assertEqual(health.check("source", str(Path(tmp) / "missing"))["error"], "source_missing")
            run.assert_not_called()

    def test_allowlist(self):
        project = {"id": "site", "name": "Site", "source": "/srv/site"}
        self.assertEqual(health.projects({"projects": [project]}), [project])
        for bad in [{"flags": "-test"}, {"source": ""}, {"binary": "http://example.test/"},
                    {"id": "-run"}, {"source": "/srv/../etc"}, {"source": "/"}, {"name": "x\n"}]:
            with self.assertRaisesRegex(health.Failure, "config_invalid"):
                health.projects({"projects": [{**project, **bad}]})
        with self.assertRaisesRegex(health.Failure, "config_invalid"):
            health.projects({"projects": [project, project]})
        with patch.object(health, "root_controlled", return_value=False):
            with self.assertRaisesRegex(health.Failure, "config_invalid"):
                health.load_projects()

    def test_isolated_go_env(self):
        with patch.object(Path, "is_dir", return_value=True), patch.dict(
                os.environ, {"GOMODCACHE": "/approved/mod", "GOFLAGS": "-exec=ignored",
                             "GOPROXY": "https://example.test", "UNRELATED_SECRET": "not for child"}):
            env = health.environment("source")
        self.assertNotIn("UNRELATED_SECRET", env)
        self.assertEqual(env["GOFLAGS"], "-mod=readonly -buildvcs=false")
        self.assertEqual(env["GOMODCACHE"], "/approved/mod")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        for key in ["CGO_ENABLED", "GOWORK", "GOENV", "GOPACKAGESDRIVER", "GOPROXY", "GOSUMDB"]:
            self.assertIn(env[key], {"0", "off"})

    def test_fixed_command(self):
        with patch.object(health.subprocess, "Popen") as start, patch.object(Path, "is_file", return_value=True), \
                patch.object(health, "DB", Path.cwd()), patch.object(health, "environment", return_value={}):
            child = start.return_value.__enter__.return_value
            child.wait.return_value = 0
            health.run_tool("source", Path.cwd())
            args, kw = start.call_args
            self.assertEqual(args[0], [str(health.TOOL), "-db", Path.cwd().as_uri(), "-format", "json",
                                       "-scan", "symbol", "-mode", "source", "./..."])
            self.assertNotIn("shell", kw)
            self.assertTrue(kw["start_new_session"])
            self.assertEqual(kw["stdin"], health.subprocess.DEVNULL)
            child.wait.return_value = 1
            with self.assertRaisesRegex(health.Failure, "binary_error"):
                health.run_tool("binary", Path("/bin/test"))
            self.assertEqual(start.call_args.args[0][-2:], ["binary", str(Path("/bin/test"))])

    @unittest.skipUnless(os.name == "posix", "Linux service path and permissions")
    def test_service(self):
        project = {"id": "router", "name": "Router", "source": "/srv/router", "binary": "/opt/router/current/router"}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "status.json"
            with patch.object(health, "OUTPUT", output), patch.object(health.os, "geteuid", return_value=1000), \
                    patch.object(health.sys, "argv", ["status.py"]), patch.object(health, "load_projects", return_value=[project]), \
                    patch.object(health, "check", side_effect=lambda mode, value: {"mode": mode}):
                health.main()
                health.main()
            data = json.loads(output.read_text())
            self.assertEqual(data["projects"][0]["checks"], [{"mode": "source"}, {"mode": "binary"}])
            self.assertEqual(list(output.parent.iterdir()), [output])
            self.assertEqual(output.stat().st_mode & 0o777, 0o640)
        with patch.object(health.os, "geteuid", return_value=0):
            with self.assertRaises(SystemExit):
                health.main()


if __name__ == "__main__":
    unittest.main()
