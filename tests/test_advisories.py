import gzip
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

src = Path(__file__).resolve().parents[1] / "deploy" / "router-advisories.py"
spec = importlib.util.spec_from_file_location("advisories", src)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class Advisories(unittest.TestCase):
    def test_priority(self):
        epss = gzip.compress(b"#date\ncve,epss,percentile\nCVE-2025-1111,0.497,0.8\nCVE-2025-3333,0.92,0.91\n")
        kev = json.dumps({"vulnerabilities": [{"cveID": "CVE-2025-2222"}]})
        self.assertEqual(a.priorities({"CVE-2025-1111", "CVE-2025-2222"}, kev, epss),
                         {"CVE-2025-1111": {"epss": 0.497}, "CVE-2025-2222": {"kev": True}})

    def test_ubuntu(self):
        raw = b"""<oval>
        <constant_variable id="v"><value>demo</value></constant_variable>
        <dpkginfo_object id="o"><name var_ref="v"/></dpkginfo_object>
        <dpkginfo_state id="s"><evr operation="less than">2</evr></dpkginfo_state>
        <dpkginfo_test id="t"><object object_ref="o"/><state state_ref="s"/></dpkginfo_test>
        <definition class="patch"><metadata><reference source="USN" ref_id="USN-1111-2"/>
        <advisory><cve>CVE-2025-1234</cve></advisory></metadata>
        <criteria><extend_definition definition_ref="oval:com.ubuntu.noble:def:100"/>
        <criterion test_ref="t"/></criteria></definition></oval>"""
        compare = lambda x, y: int(x)-int(y)
        items, skipped = a.patches(raw, {"demo": {"1","2","3"}}, compare)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["version"], "1")
        self.assertEqual(items[0]["cves"], ["CVE-2025-1234"])
        self.assertEqual(skipped, 0)
        self.assertEqual(a.patches(raw.replace(b"noble", b"other"), {"demo":{"1"}}, compare), ([], 1))

    def test_invalid_archive_cannot_replace_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            a.HOME = Path(tmp)
            (a.HOME/"db").mkdir()
            (a.HOME/"db"/"ok").touch()
            buf = io.BytesIO()
            with zipfile.ZipFile(buf,"w") as archive:
                archive.writestr("../secret", "x")
            with self.assertRaises(ValueError):
                a.go_db(buf.getvalue())
            self.assertTrue((a.HOME/"db"/"ok").is_file())
            self.assertFalse((a.HOME/"secret").exists())


if __name__ == "__main__":
    unittest.main()
