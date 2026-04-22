import subprocess

def run_nmap(target):
    result = subprocess.run(
        ["nmap", "-sV", "--script", "vuln", target],
        capture_output=True,
        text=True
    )
    return result.stdout