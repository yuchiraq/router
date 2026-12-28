"""Read the administrator's fixed local Go project list and publish dependency health.

Run unprivileged under a read-only systemd sandbox with a private network and
a pre-populated module cache. No arguments, source downloads or project commands.
"""
import datetime as dt
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile

CONFIG = Path("/etc/router/go-health.json")
OUTPUT = Path("/run/router-go-health/status.json")
CACHE = Path("/var/cache/router-go-health")
DB = Path("/var/lib/router-go-health/db")
TOOL = Path("/usr/local/bin/govulncheck")
GO = Path("/usr/local/bin/go")
MAX_OUTPUT = 32 * 1024 * 1024
PRIORITY = {"module": 0, "package": 1, "imported": 1, "symbol": 2, "reachable": 2}


class Failure(Exception):
    """Only these internal codes can leave the runner."""


def root_controlled(path):
    item = path.lstat()
    return item.st_uid == 0 and not item.st_mode & 0o022 and not stat.S_ISLNK(item.st_mode)


def absolute_path(value):
    if not isinstance(value, str) or not value.isprintable() or not 1 < len(value) <= 512:
        return False
    path = PurePosixPath(value)
    return path.anchor == "/" and str(path) == value and ".." not in path.parts


def projects(config):
    if not isinstance(config, dict) or set(config) != {"projects"}:
        raise Failure("config_invalid")
    entries = config["projects"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 16:
        raise Failure("config_invalid")
    ids = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) - {"id", "name", "source", "binary"}:
            raise Failure("config_invalid")
        key, name = entry.get("id"), entry.get("name")
        if not isinstance(key, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", key) or key in ids:
            raise Failure("config_invalid")
        ids.add(key)
        if not isinstance(name, str) or not name.strip() or len(name) > 80 or not name.isprintable():
            raise Failure("config_invalid")
        paths = [entry[m] for m in ("source", "binary") if m in entry]
        if not paths or not all(absolute_path(p) for p in paths):
            raise Failure("config_invalid")
    return entries


def load_projects():
    try:
        # Trust neither a writable parent nor a symlink to another config.
        if not all(root_controlled(p) for p in (*CONFIG.parents, CONFIG)) or not CONFIG.is_file():
            raise Failure("config_invalid")
        with CONFIG.open("rb") as f:
            data = f.read(65537)
        if len(data) > 65536:
            raise Failure("config_invalid")
        return projects(json.loads(data))
    except FileNotFoundError:
        raise Failure("config_missing") from None
    except (OSError, ValueError, RecursionError):
        raise Failure("config_invalid") from None


def target(value, mode):
    path = Path(value)
    try:
        # Permit root-controlled release links such as /opt/router/current.
        for item in (*reversed(path.parents), path):
            if item.is_symlink() and (item.lstat().st_uid or not all(root_controlled(p) for p in item.parents)):
                raise Failure("path_unsafe")
        path = path.resolve(strict=True)
        if path.stat().st_mode & 0o002:
            raise Failure("path_unsafe")
        if mode == "source":
            if not path.is_dir():
                raise Failure("source_missing")
            module = path / "go.mod"
            if module.is_symlink():
                raise Failure("path_unsafe")
            if not module.is_file():
                raise Failure("go_mod_missing")
        elif not path.is_file():
            raise Failure("binary_missing")
    except (OSError, RuntimeError):
        raise Failure(mode + "_missing") from None
    return path


def symbols_available(path):
    # Stripped binaries can produce synthetic symbol findings in govulncheck.
    # Only give symbol-level credit to Linux ELF64 files with a static symtab.
    with path.open("rb") as binary:
        header = binary.read(64)
        if len(header) != 64 or header[:6] != b"\x7fELF\x02\x01":
            raise Failure("binary_error")
        offset, = struct.unpack_from("<Q", header, 40)
        stride, count = struct.unpack_from("<HH", header, 58)
        if stride != 64 or count > 4096 or offset > os.fstat(binary.fileno()).st_size:
            return False
        binary.seek(offset)
        table = binary.read(stride * count)
        return len(table) == stride * count and any(
            struct.unpack_from("<I", table, index * stride + 4)[0] == 2 for index in range(count))


def environment(mode):
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C", "HOME": str(CACHE),
        "GOCACHE": str(CACHE), "GOPROXY": "off", "GOSUMDB": "off", "GOVCS": "*:off",
        "GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off", "GOAUTH": "off",
        "GOPACKAGESDRIVER": "off", "GOFLAGS": "-mod=readonly -buildvcs=false",
        "CGO_ENABLED": "0", "GOMAXPROCS": "2",
    }
    if mode == "source":
        cache = os.getenv("GOMODCACHE")
        if not absolute_path(cache) or not Path(cache).is_dir() or not CACHE.is_dir():
            raise Failure("cache_missing")
        env["GOMODCACHE"] = cache
    return env


def run_tool(mode, path):
    if not TOOL.is_file() or (mode == "source" and not GO.is_file()):
        raise Failure("tool_missing")
    if not (DB / "index/modules.json").is_file():
        raise Failure("db_unavailable")
    source = mode == "source"
    command = [str(TOOL), "-db", DB.as_uri(), "-format", "json", "-scan", "symbol",
               "-mode", mode, "./..." if source else str(path)]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen(command, env=environment(mode), stdin=subprocess.DEVNULL,
                              cwd=path if source else "/", stdout=out, stderr=err,
                              start_new_session=True) as child:
            try:
                code = child.wait(timeout=120 if source else 30)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise Failure("timeout") from None
        if out.tell() > MAX_OUTPUT:
            raise Failure("output_limit")
        if code:
            err.seek(0)
            message = err.read(16384).lower()
            if b"requires go " in message or b"newer go version" in message:
                raise Failure("go_version")
            if any(s in message for s in (b"module lookup disabled", b"missing go.sum", b"goproxy=off")):
                raise Failure("module_missing")
            if b"vulndb" in message or b"router-go-health/db" in message:
                raise Failure("db_unavailable")
            raise Failure(mode + "_error")
        out.seek(0)
        return out.read().decode("utf-8")


def messages(stream):
    # Protocol v1 uses consecutive JSON objects, often with multiple lines each.
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(stream):
        if stream[pos].isspace():
            pos += 1
            continue
        obj, pos = decoder.raw_decode(stream, pos)
        if not isinstance(obj, dict) or len(obj) != 1:
            raise Failure("invalid_output")
        yield next(iter(obj.items()))


def token(text, pattern):
    if not isinstance(text, str) or not re.fullmatch(pattern, text):
        raise Failure("invalid_output")
    return text


def finding(row, mode, symbols):
    first = row["trace"][0]
    issue = token(row["osv"], r"GO-[0-9]{4}-[0-9]{4,9}")
    component = token(first["module"], r"[a-zA-Z0-9][a-zA-Z0-9._~+/-]{0,255}")
    package = token(first.get("package", ""), r"[a-zA-Z0-9._~+/-]{0,256}")
    version = token(first.get("version", ""), r"[a-zA-Z0-9.+-]{0,100}")
    fixed = token(row.get("fixed_version", ""), r"[a-zA-Z0-9.+-]{0,100}")
    level = "module"
    if mode == "binary" and not symbols:
        package = ""
    if package:
        level = "imported" if mode == "source" else "package"
        if first.get("function"):
            level = "reachable" if mode == "source" else "symbol"
    return {"id": issue, "component": component, "package": package,
            "version": version, "fixed": fixed, "level": level}


def parse(stream, mode, symbols=True):
    config, sbom, aliases, strongest = {}, {}, {}, {}
    for kind, body in messages(stream):
        if not isinstance(body, dict):
            raise Failure("invalid_output")
        if kind == "config":
            config = body
        elif kind == "SBOM":
            sbom = body
        elif kind == "osv":
            # OSV entries alone are advisory metadata, not matches.
            aliases[body["id"]] = sorted({s for s in body.get("aliases", [])
                                           if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}", s)})
        elif kind == "finding":
            row = finding(body, mode, symbols)
            key = row["id"], row["component"], row["version"]
            previous = strongest.get(key)
            rank = lambda r: (-PRIORITY[r["level"]], r["package"])
            if previous is None or rank(row) < rank(previous):
                strongest[key] = row
    if (config.get("protocol_version") != "v1.0.0" or config.get("scan_mode") != mode or
            config.get("scan_level") != "symbol" or not sbom.get("modules")):
        raise Failure("invalid_output")
    if len(strongest) > 1000:
        raise Failure("output_limit")
    rows = sorted(strongest.values(), key=lambda r: (-PRIORITY[r["level"]], r["id"], r["component"]))
    for row in rows:
        row["cves"] = aliases[row["id"]]
    result = {"mode": mode, "state": "ok", "findings": rows,
              "goVersion": token(sbom.get("go_version") or config.get("go_version", ""), r"[a-zA-Z0-9.+-]{0,60}")}
    if config.get("db_last_modified"):
        stamp = dt.datetime.fromisoformat(config["db_last_modified"])
        if stamp.tzinfo is None:
            raise Failure("invalid_output")
        result["dbModified"] = stamp.isoformat()
    return result


def check(mode, value):
    try:
        path = target(value, mode)
        symbols = mode == "source" or symbols_available(path)
        return parse(run_tool(mode, path), mode, symbols)
    except Failure as err:
        reason = str(err)
    except OSError:
        reason = mode + "_error"
    except (TypeError, ValueError, KeyError, IndexError, RecursionError, OverflowError):
        reason = "invalid_output"
    return {"mode": mode, "state": "error", "error": reason, "findings": []}


def main():
    if os.geteuid() == 0 or len(sys.argv) != 1:
        raise SystemExit("Unprivileged timer only, no arguments")
    snapshot = {"projects": []}
    try:
        for project in load_projects():
            checks = [check(mode, project[mode]) for mode in ("source", "binary") if mode in project]
            snapshot["projects"].append({**project, "checks": checks})
    except Failure as err:
        snapshot["error"] = str(err)
    snapshot["takenAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
    with tempfile.NamedTemporaryFile(mode="w", dir=OUTPUT.parent, delete=False) as out:
        try:
            json.dump(snapshot, out, separators=(",", ":"), allow_nan=False)
            out.flush()
            os.fchmod(out.fileno(), 0o640)
            os.replace(out.name, OUTPUT)
        finally:
            Path(out.name).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
