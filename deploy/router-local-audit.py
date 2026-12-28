"""Read local configuration and pre-existing audit files. No target connections."""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

DIRECTORY = Path("/run/router-local-audit")
REPORTS = {
    "lynis": Path("/var/log/lynis-report.dat"),
    "ssh-audit": Path("/var/lib/router-audit/ssh-audit.json"),
    "testssl": Path("/var/lib/router-audit/testssl.json"),
}
CERTS = Path("/var/lib/router/certs")
SSH = Path("/etc/ssh")
UFW = Path("/etc/ufw")
DEFAULT_UFW = Path("/etc/default/ufw")
TCP = Path("/proc/net/tcp")
TCP6 = Path("/proc/net/tcp6")
MAX_REPORT = 4 << 20
MAX_ITEMS = 1024
MAX_FINDINGS = 64
LEVELS = {"high": 3, "medium": 2, "low": 1}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_file(path, limit, parent=None):
    """Fixed paths or validated names under a pinned directory. No FIFO waits."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not regular")
        if info.st_size > limit:
            raise OverflowError
        data = f.read(limit + 1)
        if len(data) > limit:
            raise OverflowError
        if len(data) != info.st_size or os.fstat(fd).st_mtime_ns != info.st_mtime_ns:
            raise OSError("changed while reading")
        return data, info.st_mtime


def file_group(directory, accepts, summarize, limit):
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        items = {}
        with os.scandir(parent) as entries:
            for entry in entries:
                if accepts(entry.name):
                    if len(items) >= MAX_ITEMS:
                        raise OverflowError
                    raw, _ = read_file(entry.name, limit, parent)
                    items[entry.name] = summarize(raw)
        return items
    finally:
        os.close(parent)


def cert_name(name):
    host = name.removesuffix("+rsa")
    return (len(host) <= 253 and "." in host and not re.fullmatch(r"[0-9.]+", host)
            and all(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")))


def cert_digest(raw):
    # autocert stores private PEM data before its public certificate chain.
    # Only the first public leaf participates in change detection.
    lines = raw.splitlines()
    start = lines.index(b"-----BEGIN CERTIFICATE-----") + 1
    end = lines.index(b"-----END CERTIFICATE-----", start)
    leaf = base64.b64decode(b"".join(lines[start:end]), validate=True)
    if not leaf or leaf[0] != 0x30:
        raise ValueError
    return digest(leaf)


def certificates():
    return file_group(CERTS, cert_name, cert_digest, 64 << 10)


def ssh_files():
    files = file_group(SSH, lambda name: name == "sshd_config", digest, 1 << 20)
    try:
        extra = file_group(SSH / "sshd_config.d",
                           lambda name: re.fullmatch(r"[a-zA-Z0-9_.-]{1,120}\.conf", name),
                           digest, 1 << 20)
    except FileNotFoundError:
        # A missing optional directory is different from a partial read.
        if (SSH / "sshd_config.d").exists():
            raise
        extra = {}
    files.update({"sshd_config.d/" + k: v for k, v in extra.items()})
    return files


def firewall():
    names = {"ufw.conf", "sysctl.conf", "before.rules", "before6.rules",
             "after.rules", "after6.rules", "user.rules", "user6.rules"}
    files = file_group(UFW, names.__contains__, digest, 4 << 20)
    try:
        files["default/ufw"] = digest(read_file(DEFAULT_UFW, 1 << 20)[0])
    except FileNotFoundError:
        pass
    return files


def services():
    proc = subprocess.run(
        ["/usr/bin/systemctl", "list-units", "--type=service", "--state=running",
         "--no-pager", "--no-legend", "--plain", "--full"], check=True,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
    rows = {}
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2:4] != [b"active", b"running"]:
            raise ValueError
        # Instance strings can include user names, paths or interface names.
        unit = re.sub(rb"@.*\.service$", b"@.service", fields[0])
        if re.fullmatch(rb"[A-Za-z0-9_.-]{1,120}@?\.service", unit):
            rows.setdefault(unit.decode(), set()).add(fields[0])
    if not rows:
        raise ValueError
    return {name: digest(b"\n".join(sorted(instances))) for name, instances in rows.items()}


def ports():
    bindings = {}
    for path, digits in [(TCP, 8), (TCP6, 32)]:
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            if path == TCP6:
                continue
            raise
        with stream:
            if b"local_address" not in stream.readline(2048):
                raise ValueError
            for line in stream:
                fields = line.split()
                if len(fields) < 4:
                    raise ValueError
                if fields[3] != b"0A":  # TCP_LISTEN only
                    continue
                addr, port = fields[1].split(b":")
                if len(addr) != digits or len(port) != 4:
                    raise ValueError
                number = int(port, 16)
                if not 1 <= number <= 65535:
                    raise ValueError
                bindings.setdefault(f"tcp/{number}", set()).add(addr)
    # Socket order, duplicate descriptors and PIDs must not change the result.
    return {name: digest(b"\n".join(sorted(addrs))) for name, addrs in bindings.items()}


GROUPS = {"ports": ports, "services": services, "ssh": ssh_files,
          "firewall": firewall, "certificates": certificates}


# Emit local, static wording only. Report data may include untrusted banners,
# headers, command lines, usernames, private URLs or paths.
LINUX = {
    "SSH": ("SSH", "Сверьте параметры доступа к SSH с политикой администрирования."),
    "AUTH": ("Учётные записи", "Проверьте правила входа, срок действия учётных записей и права доступа."),
    "FILE": ("Файлы", "Проверьте владельцев и права доступа к системным файлам."),
    "FILEPERM": ("Права файлов", "Сверьте права системных файлов и каталогов с рекомендацией Lynis."),
    "FIRE": ("Межсетевой экран", "Сверьте действующие правила с перечнем разрешённых подключений."),
    "PKGS": ("Пакеты", "Проверьте обновления безопасности и источники пакетов."),
    "BOOT": ("Службы", "Проверьте, какие службы запускаются автоматически и с какими правами."),
    "LOGG": ("Журналы", "Сверьте сбор, ротацию и защиту системных журналов."),
    "KRNL": ("Ядро", "Проверьте системные параметры и наличие обновлений ядра."),
    "NETW": ("Сеть", "Сверьте параметры сетевых интерфейсов с назначением сервера."),
    "TIME": ("Время", "Проверьте синхронизацию системного времени."),
    "ACCT": ("Аудит", "Проверьте настройку учёта системных событий."),
}
SSH_OPTIONS = {"key": "HostKeyAlgorithms", "kex": "KexAlgorithms",
               "mac": "MACs", "enc": "Ciphers"}
TLS_LEVELS = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
TLS_PROTOCOLS = {"SSLv2", "SSLv3", "SSL2", "SSL3", "TLS1", "TLS1_0", "TLS1_1", "TLS1_2", "TLS1_3"}


def note(items, code, level, component, advice):
    if code not in items or LEVELS[level] > LEVELS[items[code]["level"]]:
        items[code] = {"id": code, "level": level, "component": component, "advice": advice}


SSH_SETTINGS = {option.lower(): option for option in (
    "AllowAgentForwarding", "AllowTcpForwarding", "AuthenticationMethods", "ClientAliveCountMax",
    "ClientAliveInterval", "Compression", "GatewayPorts", "HostbasedAuthentication", "IgnoreRhosts",
    "LogLevel", "LoginGraceTime", "MaxAuthTries", "MaxSessions", "MaxStartups", "PasswordAuthentication",
    "PermitEmptyPasswords", "PermitRootLogin", "PermitTunnel", "PermitUserEnvironment", "Port",
    "PrintLastLog", "PubkeyAuthentication", "StrictModes", "TCPKeepAlive", "UseDNS", "UsePAM",
    "X11Forwarding", "X11UseLocalhost", "Banner", "DisableForwarding", "Protocol", "Ciphers",
    "KexAlgorithms", "MACs", "HostKeyAlgorithms", "PermitUserRC", "UsePrivilegeSeparation"
)}


def lynis(data, items):
    score = None
    for line in data.splitlines():
        name, _, value = line.partition("=")
        if name == "hardening_index":
            if not re.fullmatch(r"[0-9]{1,3}", value) or int(value) > 100:
                raise ValueError
            score = int(value)
        if name in ("warning[]", "suggestion[]"):
            code, sep, _ = value.partition("|")
            if code == "LYNIS" and sep:
                note(items, "LYNIS", "low", "Lynis", "Проверьте служебное замечание в отчёте и версию пакета Lynis.")
                continue
            if code == "NONE" and sep:
                note(items, "lynis-coverage", "low", "Lynis", "Сверьте охват проверки с локальным журналом Lynis.")
                continue
            if not sep or not re.fullmatch(r"[A-Z]{2,12}-[0-9]{3,6}", code):
                raise ValueError
            category = code.partition("-")[0]
            component, advice = LINUX.get(category, ("Linux", "Сверьте настройку по номеру проверки в локальном отчёте Lynis."))
            if code == "SSH-7408":
                parts = value.split("|", 3)
                option = SSH_SETTINGS.get(parts[2].partition(" ")[0].lower()) if len(parts) > 2 else None
                if option:
                    code += "-" + option
                    component = "SSH · " + option
                    advice = "Сверьте параметр " + option + " с профилем Lynis и политикой доступа. Сохраните резервный вход перед изменениями."
            if code == "FIRE-4513":
                advice = "Сверьте счётчики правил iptables с ожидаемым трафиком и проверьте назначение неиспользуемых правил."
            if code == "BOOT-5264":
                advice = "Проверьте ограничения и разрешения системных служб по отчёту systemd."
            note(items, code, "medium" if name == "warning[]" else "low", component, advice)
    if score is None and not items:
        raise ValueError
    return score


def ssh_audit(data, items):
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError
    if isinstance(result.get("passed"), bool):
        if not result["passed"]:
            note(items, "ssh-policy", "medium", "Политика SSH",
                 "Сверьте конфигурацию SSH с профилем, выбранным в локальном отчёте.")
        return
    seen = False

    def warn(kind, level):
        option = SSH_OPTIONS[kind]
        note(items, "ssh-" + kind, level, "SSH · " + option,
             "Сверьте параметр " + option + " с рекомендациями SSH Audit и требованиями клиентов.")

    for kind in SSH_OPTIONS:
        for entry in result.get(kind, []):
            details = entry.get("notes")
            if not isinstance(details, dict) or not entry.get("algorithm"):
                raise ValueError
            seen = True
            if details.get("fail") or details.get("warn"):
                warn(kind, "high" if details.get("fail") else "medium")
    recommendations = result.get("recommendations", {})
    for label, level in (("critical", "high"), ("warning", "medium")):
        for action in recommendations.get(label, {}).values():
            for kind in SSH_OPTIONS:
                if action.get(kind):
                    seen = True
                    warn(kind, level)
    if not seen:
        raise ValueError


def tls_entries(result):
    if isinstance(result, list):
        yield from result
        return
    if not isinstance(result, dict) or not isinstance(result.get("scanResult"), list):
        raise ValueError
    for target in result["scanResult"]:
        for section in target.values():
            if isinstance(section, list):
                for row in section:
                    if isinstance(row, dict) and "id" in row:
                        yield row


def testssl(data, items):
    seen = False
    for entry in tls_entries(json.loads(data)):
        ident, severity = entry.get("id"), entry.get("severity")
        if not isinstance(ident, str) or not ident or not isinstance(severity, str):
            raise ValueError
        level = TLS_LEVELS.get(severity.upper())
        if severity.upper() in ("WARN", "FATAL", "ERROR"):
            note(items, "tls-report", "low", "Отчёт TLS",
                 "В отчёте есть ошибки сбора данных. Проверьте полноту локального отчёта.")
            seen = True
            continue
        if ident in TLS_PROTOCOLS:
            code, component, advice = ("tls-" + ident, "TLS · " + ident,
                "Сверьте разрешённые версии протокола с политикой TLS этого сервиса.")
        elif ident.lower().startswith(("cipher", "fs_", "perfect_forward_secrecy")):
            code, component, advice = ("tls-ciphers", "TLS · Наборы шифров",
                "Сверьте наборы шифров и их порядок с профилем TLS сервиса.")
        elif ident.lower().startswith(("cert_", "chain_", "ocsp_", "serverkey")):
            code, component, advice = ("tls-certificate", "TLS · Сертификат",
                "Проверьте срок действия сертификата, имя сервиса и цепочку доверия.")
        elif ident.lower().startswith(("hsts", "strict_transport_security")):
            code, component, advice = ("tls-hsts", "HTTPS · HSTS",
                "Проверьте политику Strict-Transport-Security для опубликованного сайта.")
        else:
            continue
        if not level and severity.upper() not in ("OK", "INFO", "DEBUG"):
            raise ValueError
        seen = True
        if level:
            note(items, code, level, component, advice)
    if not seen:
        raise ValueError


PARSERS = {"lynis": lynis, "ssh-audit": ssh_audit, "testssl": testssl}


def report(tool, path):
    if tool == "lynis" and path == Path("/var/log/lynis-report.dat") and Path("/var/lib/router-lynis/lynis-report.dat").is_file():
        path = Path("/var/lib/router-lynis/lynis-report.dat")
    out = {"tool": tool, "state": "invalid", "findings": [], "truncated": False}
    try:
        raw, mtime = read_file(path, MAX_REPORT)
        out["updatedAt"] = dt.datetime.fromtimestamp(mtime, dt.timezone.utc).isoformat()
        items = {}
        score = PARSERS[tool](raw.decode("utf-8-sig"), items)
        if score is not None:
            out["score"] = score
        ordered = sorted(items.values(), key=lambda x: (-LEVELS[x["level"]], x["id"]))
        out.update(state="ok", findings=ordered[:MAX_FINDINGS], truncated=len(ordered) > MAX_FINDINGS)
    except FileNotFoundError:
        out["state"] = "unavailable"
    except OSError:
        out["state"] = "unreadable"
    except OverflowError:
        out["state"] = "too_large"
    except (ValueError, AttributeError, TypeError, RecursionError):
        pass
    return out


def snapshot():
    groups, missing = {}, []
    for name, collect in GROUPS.items():
        try:
            values = collect()
            if len(values) > MAX_ITEMS:
                raise OverflowError
            groups[name] = values
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
            # A partial read must not create spurious removal events.
            missing.append(name)
    return {"takenAt": dt.datetime.now(dt.timezone.utc).isoformat(), "groups": groups,
            "missing": missing, "reports": [report(k, v) for k, v in REPORTS.items()]}


def main():
    data = snapshot()
    with tempfile.NamedTemporaryFile(mode="w", dir=DIRECTORY, delete=False) as out:
        try:
            json.dump(data, out, separators=(",", ":"), allow_nan=False)
            out.flush()
            os.fchmod(out.fileno(), 0o640)
            os.replace(out.name, DIRECTORY / "status.json")
        finally:
            Path(out.name).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
