import subprocess
import shutil

ZAP_TIMEOUT_SECONDS = 30

def run_zap(target):
    try:
        if not shutil.which("zap-cli"):
            return "ZAP skipped: zap-cli is not installed or is not on PATH."

        result = subprocess.run(
            ["zap-cli", "quick-scan", target],
            capture_output=True,
            text=True,
            timeout=ZAP_TIMEOUT_SECONDS
        )
        return result.stdout or result.stderr or "ZAP completed with no output."
    except subprocess.TimeoutExpired:
        return f"ZAP Error: scan timed out after {ZAP_TIMEOUT_SECONDS} seconds."
    except Exception as e:
        return f"ZAP Error: {str(e)}"
