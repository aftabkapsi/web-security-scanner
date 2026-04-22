from .nikto import run_nikto
from .nmap import run_nmap
from .zap import run_zap

def run_all_scans(target):
    results = {}

    try:
        results["nikto"] = run_nikto(target)
    except Exception as e:
        results["nikto"] = f"Error: {str(e)}"

    try:
        results["nmap"] = run_nmap(target)
    except Exception as e:
        results["nmap"] = f"Error: {str(e)}"

    try:
        results["zap"] = run_zap(target)
    except Exception as e:
        results["zap"] = f"Error: {str(e)}"

    return results