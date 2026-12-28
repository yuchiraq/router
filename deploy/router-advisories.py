"""Download whole public advisory feeds. No host identifier or module name in requests."""
import bz2
import csv
import datetime as dt
import gzip
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import urlopen
import xml.etree.ElementTree as ET
import zipfile

HOME = Path("/var/lib/router-go-health")
MIB = 1024 * 1024
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
SOURCES = {
    "go": "https://vuln.go.dev/vulndb.zip",
    "ubuntu": "https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
}


def limited(stream, limit):
    raw = stream.read(limit+1)
    if len(raw) > limit:
        raise ValueError("size")
    return raw


def download(name):
    with urlopen(SOURCES[name], timeout=35) as response:
        if not response.url.startswith("https://"):
            raise ValueError("transport")
        return limited(response, 16*MIB)


def go_db(raw):
    aliases = set()
    with tempfile.TemporaryDirectory(dir=HOME) as tmp, zipfile.ZipFile(io.BytesIO(raw)) as db:
        stage = Path(tmp) / "db"
        stage.mkdir()
        (stage/"index").mkdir()
        (stage/"ID").mkdir()
        total = 0
        for info in db.infolist():
            name = info.filename
            if not re.fullmatch(r"(?:index/(?:modules|db|vulns)|ID/GO-\d{4}-\d+)\.json", name):
                continue
            with db.open(info) as file:
                content = limited(file, 8*MIB)
            total += len(content)
            if total > 128*MIB:
                raise ValueError("go db size")
            data = json.loads(content)
            if name.startswith("ID/"):
                if name != "ID/" + data["id"] + ".json":
                    raise ValueError("go id")
                aliases.update(c for c in data.get("aliases", []) if CVE.fullmatch(c))
            (stage/name).write_bytes(content)
        if not aliases or not all((stage/"index"/(s+".json")).is_file() for s in ("modules", "vulns", "db")):
            raise ValueError("missing index")
        dest = HOME/"db"
        old = Path(tmp)/"prev"
        if dest.exists():
            dest.rename(old)
        try:
            stage.rename(dest)
        except OSError:
            if old.exists():
                old.rename(dest)
            raise
    return aliases


def installed():
    import apt_pkg
    apt_pkg.init_system()
    raw = subprocess.check_output(["/usr/bin/dpkg-query", "-W", "-f=${Package} ${db:Status-Abbrev} ${Version}\n"], text=True, timeout=30)
    packages = {}
    for line in raw.splitlines():
        p = line.split()
        if len(p) == 3 and p[1][1:] == "i":
            packages.setdefault(p[0], set()).add(p[2])
    if not packages:
        raise ValueError("dpkg")
    return packages, apt_pkg.version_compare


def patches(xml, packages, compare):
    # Only ordinary Ubuntu package USNs with an unambiguous EVR test.
    # Skip kernel / livepatch or compound applicability constraints.
    if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
        raise ValueError("xml")
    root = ET.fromstring(xml)
    for el in root.iter():
        el.tag = el.tag.split("}")[-1]
    variables = {x.get("id"): [v.text for v in x.findall("value") if v.text in packages]
                 for x in root.iter("constant_variable")}
    objects = {o.get("id"): variables.get(o.find("name").get("var_ref"), [])
               for o in root.iter("dpkginfo_object") if o.find("name") is not None}
    fixes = {s.get("id"): s[0].text for s in root.iter("dpkginfo_state")
             if len(s) == 1 and s[0].tag == "evr" and s[0].get("operation") == "less than"}
    tests = {}
    for t in root.iter("dpkginfo_test"):
        if t.find("state") is not None and t.find("object") is not None:
            tests[t.get("id")] = (objects.get(t.find("object").get("object_ref"), []),
                                  fixes.get(t.find("state").get("state_ref")))
    if not tests or not fixes:
        raise ValueError("unsupported schema")
    items, skipped = {}, 0
    for d in root.iter("definition"):
        if d.get("class") != "patch":
            continue
        usn = d.find("metadata/reference[@source='USN']")
        criteria = d.find("criteria")
        if (usn is None or not re.fullmatch(r"USN-\d+-\d+", usn.get("ref_id", "")) or criteria is None
                or criteria.find("extend_definition[@definition_ref='oval:com.ubuntu.noble:def:100']") is None
                or any(c.get("operator") != "OR" for c in criteria.iter("criteria") if c is not criteria)
                or any(c.get("negate") == "true" for c in criteria.iter())):
            skipped += 1
            continue
        for c in criteria.iter("criterion"):
            names, fixed = tests.get(c.get("test_ref"), ([], None))
            if not fixed:
                continue
            for name in names:
                for version in packages[name]:
                    if compare(version, fixed) >= 0:
                        continue
                    key = (name, version)
                    row = items.setdefault(key, {"component": name, "version": version, "fixed": fixed,
                                                 "notices": set(), "cves": set()})
                    if compare(row["fixed"], fixed) < 0:
                        row["fixed"] = fixed
                    row["notices"].add(usn.get("ref_id"))
                    row["cves"].update(v.text for v in d.findall("metadata/advisory/cve") if CVE.fullmatch(v.text or ""))
    for v in items.values():
        for key in ("cves", "notices"):
            v[key] = sorted(v[key])
    return list(items.values()), skipped


def ubuntu(raw):
    if 'VERSION_CODENAME=noble' not in Path("/etc/os-release").read_text().splitlines():
        raise ValueError("unsupported OS")
    with bz2.open(io.BytesIO(raw)) as file:
        return patches(limited(file, 112*MIB), *installed())


def priorities(cves, kev, epss):
    known = {x["cveID"] for x in json.loads(kev)["vulnerabilities"]} if kev else None
    if known is not None and not known:
        raise ValueError("kev")
    result = {}
    if epss:
        with gzip.open(io.BytesIO(epss)) as file:
            csvdata = limited(file, 48*MIB).decode()
        rows = csv.DictReader(line for line in csvdata.splitlines() if not line.startswith("#"))
        if not rows.fieldnames or not {"cve","epss"}.issubset(rows.fieldnames):
            raise ValueError("epss")
        for r in rows:
            if r["cve"] in cves and 0 <= float(r["epss"]) <= 1:
                result[r["cve"]] = {"epss": float(r["epss"])}
    if known is not None:
        for cve in known & cves:
            result.setdefault(cve, {})["kev"] = True
    return result


def main():
    status, cves = {"sources": {}, "packages": [], "risk": {}}, set()
    raw = {}
    for name in SOURCES:
        try:
            data = download(name)
            if name == "go":
                cves.update(go_db(data))
            elif name == "ubuntu":
                status["packages"], status["skipped"] = ubuntu(data)
                cves.update(k for row in status["packages"] for k in row["cves"])
            else:
                raw[name] = data
            status["sources"][name] = True
        except Exception as exc:
            status["sources"][name] = False
            print(name, type(exc).__name__)
    for name in ("kev", "epss"):
        if name not in raw:
            continue
        try:
            for cve, risk in priorities(cves, raw[name] if name == "kev" else None, raw[name] if name == "epss" else None).items():
                status["risk"].setdefault(cve, {}).update(risk)
        except Exception as exc:
            status["sources"][name] = False
            print(name, type(exc).__name__)
    status["takenAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
    with tempfile.NamedTemporaryFile(mode="w", dir=HOME, delete=False) as out:
        json.dump(status, out, separators=(",", ":"), allow_nan=False)
        out.flush()
        os.fchmod(out.fileno(), 0o640)
        os.replace(out.name, HOME/"feed.json")


if __name__ == "__main__":
    main()
