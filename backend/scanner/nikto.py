import subprocess

NIKTO_TIMEOUT_SECONDS = 30

def run_nikto(target):
    try:
        target = target.strip()

        if not target.startswith(("http://", "https://")):
            target = "http://" + target

        process = subprocess.Popen(
            ["nikto", "-h", target, "-nointeractive"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        try:
            stdout, stderr = process.communicate(timeout=NIKTO_TIMEOUT_SECONDS)
            return stdout or stderr or "Nikto completed with no output."
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            output = stdout or stderr
            if output:
                return (
                    output.rstrip()
                    + f"\n\nNikto stopped after {NIKTO_TIMEOUT_SECONDS} seconds."
                )
            return f"Nikto Error: scan timed out after {NIKTO_TIMEOUT_SECONDS} seconds."
    except FileNotFoundError:
        return "Nikto Error: nikto is not installed or is not on PATH."
    except Exception as e:
        return f"Nikto Error: {str(e)}"
