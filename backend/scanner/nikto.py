import subprocess

def run_nikto(target):
    try:
        result = subprocess.run(
            ["nikto", "-h", target],
            capture_output=True,
            text=True
        )
        return result.stdout
    except Exception as e:
        return f"Nikto Error: {str(e)}"