import subprocess

def run_zap(target):
    result = subprocess.run(
        ["zap-cli", "quick-scan", target],
        capture_output=True,
        text=True
    )
    return result.stdout