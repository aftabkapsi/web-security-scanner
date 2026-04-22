from .nikto import run_nikto
from .nmap import run_nmap
from .zap import run_zap

def run_all_scans(target):
    return {
        "nikto": run_nikto(target),
        "nmap": run_nmap(target),
        "zap": "Not configured"
    }