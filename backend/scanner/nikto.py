import subprocess

def run_nikto(target):
    result = subprocess.run(
        ["nikto", "-h", target],
        capture_output=True,
        text=True
    )
    return result.stdout