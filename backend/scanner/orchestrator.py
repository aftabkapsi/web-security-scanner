from concurrent.futures import ThreadPoolExecutor

from .nikto import run_nikto
from .nmap import run_nmap
from .zap import run_zap

def run_all_scans(target):
    scanners = {
        "nikto": run_nikto,
        "nmap": run_nmap,
        "zap": run_zap,
    }

    with ThreadPoolExecutor(max_workers=len(scanners)) as executor:
        futures = {
            name: executor.submit(scanner, target)
            for name, scanner in scanners.items()
        }

    return {
        name: future.result()
        for name, future in futures.items()
    }
