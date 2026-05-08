import subprocess
from urllib.parse import urlparse

NMAP_TIMEOUT_SECONDS = 30

def _host_from_target(target):
    parsed = urlparse(target if "://" in target else f"//{target}")
    return parsed.hostname or target.strip().split("/")[0]

def run_nmap(target):
    try:
        host = _host_from_target(target)

        if not host:
            return "Nmap Error: invalid target"

        result = subprocess.run(
            [
                "nmap",
                "-F",
                "--open",
                "-T4",
                "--host-timeout",
                f"{NMAP_TIMEOUT_SECONDS}s",
                host,
            ],
            capture_output=True,
            text=True,
            timeout=NMAP_TIMEOUT_SECONDS + 5
        )
        return result.stdout or result.stderr or "Nmap completed with no output."
    except FileNotFoundError:
        return "Nmap Error: nmap is not installed or is not on PATH."
    except subprocess.TimeoutExpired:
        return f"Nmap Error: scan timed out after {NMAP_TIMEOUT_SECONDS} seconds."
    except Exception as e:
        return f"Nmap Error: {str(e)}"
