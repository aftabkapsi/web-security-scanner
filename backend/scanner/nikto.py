from pathlib import Path
import subprocess
import http.client
import ssl
from urllib.parse import urlparse

from .tools import resolve_command, run_tracked_process

NIKTO_TIMEOUT_SECONDS = 180
NIKTO_ENV_VAR = "NIKTO_CMD"
NIKTO_NAMES = ["nikto", "nikto.pl"]
NIKTO_SCRIPT_PATHS = [
    r"C:\tmp\nikto\program\nikto.pl",
    r"C:\Nikto\program\nikto.pl",
    r"C:\Program Files\Nikto\program\nikto.pl",
]
PERL_ENV_VAR = "PERL_CMD"
PERL_NAMES = ["perl", "perl.exe"]
PERL_PATHS = [
    r"C:\Strawberry\perl\bin\perl.exe",
    r"C:\Perl64\bin\perl.exe",
]
nikto_unavailable_reason = "Nikto executable was not found."
SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]


def _normalize_url(target):
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    return target

def _basic_web_checks(target):
    url = _normalize_url(target)
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    connection_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    context = ssl.create_default_context() if parsed.scheme == "https" else None

    try:
        if parsed.scheme == "https":
            conn = connection_class(parsed.hostname, parsed.port or 443, timeout=10, context=context)
        else:
            conn = connection_class(parsed.hostname, parsed.port or 80, timeout=10)

        conn.request("GET", path, headers={"User-Agent": "WebSecurityScanner/1.0"})
        response = conn.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        response.read(1024)
        conn.close()
    except OSError as exc:
        if getattr(exc, "winerror", None) == 10013:
            return (
                "Nikto is unavailable, and Windows blocked the built-in HTTP check. "
                "Allow Python through Windows Defender Firewall, then retry the scan."
            )
        return f"Nikto is unavailable. Built-in web checks failed: {exc}"
    except Exception as exc:
        return f"Nikto is unavailable. Built-in web checks failed: {exc}"

    lines = [
        "Nikto is not installed, so built-in basic web checks were used.",
        f"HTTP status: {response.status} {response.reason}",
    ]

    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    if server:
        lines.append(f"Server header exposed: {server}")
    if powered_by:
        lines.append(f"X-Powered-By header exposed: {powered_by}")

    missing = [header for header in SECURITY_HEADERS if header not in headers]
    if missing:
        lines.append("Missing security headers:")
        lines.extend(f"- {header}" for header in missing)
    else:
        lines.append("Common security headers are present.")

    return "\n".join(lines)

def _resolve_nikto_runner():
    global nikto_unavailable_reason

    command = _resolve_nikto_command()
    if command:
        return "local", command

    return None, None

def _resolve_nikto_command():
    global nikto_unavailable_reason

    command = resolve_command(NIKTO_ENV_VAR, NIKTO_NAMES)
    if command:
        usable, reason = _command_is_usable(command)
        if usable:
            nikto_unavailable_reason = None
            return command
        nikto_unavailable_reason = f"{NIKTO_ENV_VAR} is set, but the command is not usable: {reason}"
        return None

    perl = resolve_command(PERL_ENV_VAR, PERL_NAMES, PERL_PATHS)
    if not perl:
        nikto_unavailable_reason = "Perl is not installed or was not found."
        return None

    blocked_paths = []
    for script in NIKTO_SCRIPT_PATHS:
        usable, reason = _script_is_usable(script)
        if usable:
            nikto_unavailable_reason = None
            return perl + [script]
        if reason:
            blocked_paths.append(f"{script}: {reason}")

    if blocked_paths:
        nikto_unavailable_reason = "Nikto was found but cannot be read. Windows Defender may be blocking it. " + "; ".join(blocked_paths)
    elif any(Path(script).parent.exists() for script in NIKTO_SCRIPT_PATHS):
        nikto_unavailable_reason = "Nikto files are present, but nikto.pl is missing. Windows Defender likely quarantined it."
    else:
        nikto_unavailable_reason = "Nikto executable was not found. Built-in web checks will be used instead."
    return None

def _script_is_usable(script):
    path = Path(script)
    if not path.exists():
        return False, None

    try:
        with path.open("rb") as handle:
            handle.read(1)
        return True, None
    except OSError as exc:
        return False, str(exc)

def _command_is_usable(command):
    if not command:
        return False, "empty command"

    executable = Path(command[0])
    if "\\" in command[0] or "/" in command[0]:
        if not executable.exists():
            return False, f"{command[0]} does not exist"

    for argument in command[1:]:
        if argument.lower().endswith((".pl", ".exe", ".bat", ".cmd")):
            path = Path(argument)
            if not path.exists():
                return False, f"{argument} does not exist"
            if argument.lower().endswith(".pl"):
                usable, reason = _script_is_usable(argument)
                if not usable:
                    return False, reason or f"{argument} cannot be read"

    return True, None

def run_nikto(target, scan_id=None):
    try:
        target = _normalize_url(target)

        _, command = _resolve_nikto_runner()
        if not command:
            return _basic_web_checks(target)

        import subprocess
        try:
            returncode, stdout, stderr = run_tracked_process(
                scan_id,
                command + ["-h", target, "-nointeractive", "-maxtime", str(NIKTO_TIMEOUT_SECONDS)],
                NIKTO_TIMEOUT_SECONDS
            )
            output = stdout or stderr or "Nikto completed with no output."
            if "[FAIL] Unable to connect" in output:
                return _basic_web_checks(target)
            if returncode not in (0, None):
                return f"Nikto Error: {output}"
            return output
        except subprocess.TimeoutExpired as exc:
            output = exc.output or exc.stderr
            if output:
                return (
                    output.rstrip()
                    + f"\n\nNikto stopped after {NIKTO_TIMEOUT_SECONDS} seconds."
                )
            return f"Nikto Error: scan timed out after {NIKTO_TIMEOUT_SECONDS} seconds."
    except FileNotFoundError:
        return _basic_web_checks(target)
    except Exception as e:
        return f"Nikto Error: {str(e)}"
