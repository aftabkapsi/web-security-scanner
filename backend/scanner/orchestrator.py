from concurrent.futures import ThreadPoolExecutor

from .nikto import run_nikto
from .nmap import NMAP_ENV_VAR, NMAP_NAMES, NMAP_PATHS, run_nmap
from .tools import command_status, cancel_active_scan
from .zap import ZAP_CLI_ENV_VAR, ZAP_CLI_NAMES, ZAP_ENV_VAR, ZAP_NAMES, ZAP_PATHS, run_zap
from . import nikto as nikto_module
from .nikto import NIKTO_ENV_VAR, _resolve_nikto_runner

def run_all_scans(target, selected_scanners=None, scan_id=None):
    all_scanners = {
        "nikto": run_nikto,
        "nmap": run_nmap,
        "zap": run_zap,
    }

    if selected_scanners is None:
        selected_scanners = list(all_scanners.keys())

    scanners = {
        name: scanner
        for name, scanner in all_scanners.items()
        if name in selected_scanners
    }

    if not scanners:
        return {}

    with ThreadPoolExecutor(max_workers=len(scanners)) as executor:
        futures = {
            name: executor.submit(scanner, target, scan_id)
            for name, scanner in scanners.items()
        }

        results = {}
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except Exception as exc:
                results[name] = f"{name.upper()} Error: {exc}"

    return results

def cancel_scan(scan_id):
    cancel_active_scan(scan_id)


def scanner_status():
    nikto_runner, nikto_command = _resolve_nikto_runner()
    return {
        "nmap": command_status("Nmap", NMAP_ENV_VAR, NMAP_NAMES, NMAP_PATHS),
        "nikto": {
            "name": "Nikto",
            "available": nikto_command is not None,
            "command": " ".join(nikto_command) if nikto_command else None,
            "runner": nikto_runner,
            "env_var": NIKTO_ENV_VAR,
            "reason": nikto_module.nikto_unavailable_reason,
        },
        "zap": {
            "name": "OWASP ZAP",
            "available": (
                command_status("zap-cli", ZAP_CLI_ENV_VAR, ZAP_CLI_NAMES)["available"]
                or command_status("ZAP", ZAP_ENV_VAR, ZAP_NAMES, ZAP_PATHS)["available"]
            ),
            "command": (
                command_status("zap-cli", ZAP_CLI_ENV_VAR, ZAP_CLI_NAMES)["command"]
                or command_status("ZAP", ZAP_ENV_VAR, ZAP_NAMES, ZAP_PATHS)["command"]
            ),
            "env_var": f"{ZAP_CLI_ENV_VAR} or {ZAP_ENV_VAR}",
        },
    }
