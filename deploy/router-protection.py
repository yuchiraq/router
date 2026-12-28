"""Fixed local status queries. Never receive arguments from Router or send it logs."""
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

DIRECTORY = Path("/run/router-protection")
TOOLS = {
    "fail2ban": "fail2ban",
    "crowdsec": "crowdsec",
    "crowdsec-firewall-bouncer-iptables": "crowdsec-firewall-bouncer",
    "crowdsec-firewall-bouncer-nftables": "crowdsec-firewall-bouncer",
    "ufw": "ufw",
    "apparmor": "apparmor",
    "openssh-server": "ssh",
    "unattended-upgrades": "unattended-upgrades",
    "rkhunter": None,
    "lynis": None,
    "auditd": "auditd",
    "clamav-daemon": "clamav-daemon",
    "sshguard": "sshguard",
    "suricata": "suricata",
}
LOGS = {"crowdsec": "crowdsec.log", "rkhunter": "rkhunter.log",
        "unattended-upgrades": "unattended-upgrades/unattended-upgrades.log"}


def query(*args, partial=False):
    try:
        result = subprocess.run(args, timeout=4, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, errors="replace", env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
        if result.returncode == 0 or partial:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def iso(timestamp):
    return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat()


def number(text):
    return int(text) if re.fullmatch(r"[0-9]{1,12}", text) else None


def installed():
    rows = query("/usr/bin/dpkg-query", "-W", "-f=${Package} ${db:Status-Abbrev} ${Version}\n", *TOOLS, partial=True)
    versions = {}
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[0] in TOOLS and fields[1][1:] == "i":
            versions[fields[0]] = fields[2]
    return versions


def inventory():
    versions = installed()
    services = {TOOLS[p] + ".service" for p in versions if TOOLS[p]}
    services.add("apt-daily-upgrade.timer")
    raw = query("/usr/bin/systemctl", "--timestamp=unix", "show",
                "-p", "Id,ActiveState,NRestarts,ActiveEnterTimestamp,LoadState", *sorted(services), partial=True)
    units = {}
    for block in raw.split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if props.get("LoadState") == "loaded":
            units[props.get("Id")] = props
    tools = []
    for package, unit in TOOLS.items():
        if package not in versions:
            continue
        service = units.get(f"{unit}.service", {})
        state = service.get("ActiveState", "unknown") if unit else "installed"
        info = {"package": package, "version": versions[package], "state": state,
                "restarts": number(service.get("NRestarts", ""))}
        start = service.get("ActiveEnterTimestamp", "")
        if state == "active" and re.fullmatch(r"@[0-9]{1,10}", start):
            info["since"] = iso(int(start[1:]))
        if package in LOGS:
            try:
                info["logUpdated"] = iso((Path("/var/log") / LOGS[package]).stat().st_mtime)
            except OSError:
                pass
        if package == "ufw":
            # The oneshot unit can stay "active (exited)" even with UFW disabled.
            status = query("/usr/sbin/ufw", "status", "verbose")
            info["state"] = {"Status: active": "active", "Status: inactive": "inactive"}.get(
                status.partition("\n")[0], "unknown")
            info.pop("since", None)
            policy = re.search(r"^Default: (allow|deny|reject) \(incoming\)", status, re.M)
            if policy:
                info["incoming"] = policy[1]
        if package == "apparmor":
            info["enforced"] = number(query("/usr/sbin/aa-status", "--enforced"))
        if package == "unattended-upgrades":
            info["timer"] = units.get("apt-daily-upgrade.timer", {}).get("ActiveState", "unknown")
        tools.append(info)
    return tools


def bans_with_time(text):
    bans = []
    for line in text.splitlines():
        try:
            ip = ipaddress.ip_address(line.split()[0])
        except (ValueError, IndexError):
            continue
        if "%" in str(ip):
            continue
        item = {"ip": str(ip)}
        stamp = r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)"
        match = re.fullmatch(r"\S+\s+" + stamp + r"\s+\+\s+(-?\d+)\s+=\s+" + stamp, line.strip())
        if match and int(match[2]) > 0:
            try:
                # The daemon prints local wall clock timestamps.
                def local(value):
                    return dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S").astimezone().isoformat()
                item.update(since=local(match[1]), until=local(match[3]))
            except ValueError:
                pass
        bans.append(item)
    return bans


def ssh_status():
    client = "/usr/bin/fail2ban-client"
    status = query(client, "status", "sshd")
    stats = {}
    for label, key in [("Currently banned", "active"), ("Total banned", "total"),
                       ("Currently failed", "failed"), ("Total failed", "totalFailed")]:
        found = re.search(label + r":[ \t]+([0-9]+)", status)
        if not found:
            return None
        stats[key] = int(found[1])
    for param in ("maxretry", "findtime", "bantime"):
        value = query(client, "get", "sshd", param)
        stats[param] = -1 if value == "-1" else number(value)
    bans = bans_with_time(query(client, "get", "sshd", "banip", "--with-time"))
    stats["bans"] = bans
    stats["complete"] = len(bans) == stats["active"]
    return stats


def main():
    tools = inventory()
    ssh = ssh_status() if any(t["package"] == "fail2ban" for t in tools) else None
    snapshot = {"takenAt": dt.datetime.now(dt.timezone.utc).isoformat(), "tools": tools, "ssh": ssh}
    with tempfile.NamedTemporaryFile(mode="w", dir=DIRECTORY, delete=False) as out:
        try:
            json.dump(snapshot, out, separators=(",", ":"), allow_nan=False)
            out.flush()
            os.fchmod(out.fileno(), 0o640)
            os.replace(out.name, DIRECTORY / "status.json")
        finally:
            Path(out.name).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
