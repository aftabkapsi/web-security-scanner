import subprocess

def run_nmap(target):
    try:
        target = target.replace("http://", "").replace("https://", "").strip("/")

        result = subprocess.run(
            ["nmap", "-sV", target],
            capture_output=True,
            text=True
        )
        return result.stdout
    except Exception as e:
        return f"Nmap Error: {str(e)}"