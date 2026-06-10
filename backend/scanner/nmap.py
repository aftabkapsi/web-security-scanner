import subprocess
import socket
from urllib.parse import urlparse

from .tools import resolve_command, run_tracked_process

NMAP_TIMEOUT_SECONDS = 30
NMAP_ENV_VAR = "NMAP_CMD"
NMAP_NAMES = ["nmap", "nmap.exe"]
NMAP_PATHS = [
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
]
COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}

def _host_from_target(target):
    parsed = urlparse(target if "://" in target else f"//{target}")
    return parsed.hostname or target.strip().split("/")[0].split(":")[0]

def _run_basic_port_scan(host):
    open_ports = []

    for port, service in COMMON_PORTS.items():
        try:
            with socket.create_connection((host, port), timeout=1):
                open_ports.append((port, service))
        except OSError:
            continue

    if not open_ports:
        return (
            "Nmap is not installed, so a built-in basic TCP check was used.\n"
            "No common open ports were found."
        )

    lines = [
        "Nmap is not installed, so a built-in basic TCP check was used.",
        "",
        "Open common ports:",
    ]
    lines.extend(f"- {port}/tcp ({service})" for port, service in open_ports)
    return "\n".join(lines)

def run_nmap(target, scan_id=None):
    try:
        host = _host_from_target(target)

        if not host:
            return "Nmap Error: invalid target"

        command = resolve_command(NMAP_ENV_VAR, NMAP_NAMES, NMAP_PATHS)
        if not command:
            return _run_basic_port_scan(host)

        import subprocess
        try:
            returncode, stdout, stderr = run_tracked_process(
                scan_id,
                command + [
                    "-F",
                    "--open",
                    "-T4",
                    "--host-timeout",
                    f"{NMAP_TIMEOUT_SECONDS}s",
                    host,
                ],
                NMAP_TIMEOUT_SECONDS + 5
            )
            return stdout or stderr or "Nmap completed with no output."
        except subprocess.TimeoutExpired:
            return f"Nmap Error: scan timed out after {NMAP_TIMEOUT_SECONDS} seconds."
    except FileNotFoundError:
        return _run_basic_port_scan(host)
    except Exception as e:
        return f"Nmap Error: {str(e)}"
