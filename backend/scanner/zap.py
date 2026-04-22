import subprocess

def run_zap(target):
    try:
        result = subprocess.run(
            ["zap-cli", "quick-scan", target],
            capture_output=True,
            text=True
        )
        return result.stdout
    except Exception as e:
        return f"ZAP Error: {str(e)}"