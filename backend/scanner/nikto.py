import subprocess

def run_nikto(target):
    try:
        if not target.startswith("http"):
            target = "http://" + target

        result = subprocess.run(
            ["nikto", "-h", target],
            capture_output=True,
            text=True
        )
        return result.stdout
    except Exception as e:
        return f"Nikto Error: {str(e)}"