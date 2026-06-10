import subprocess
import http.client
import ssl
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from .tools import resolve_command, run_tracked_process

ZAP_TIMEOUT_SECONDS = 500
ZAP_CLI_ENV_VAR = "ZAP_CLI_CMD"
ZAP_CLI_NAMES = ["zap-cli", "zap-cli.exe"]
ZAP_ENV_VAR = "ZAP_CMD"
ZAP_NAMES = ["zap.bat", "zap.sh"]
ZAP_PATHS = [
    r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat",
]
COOKIE_FLAGS = ["httponly", "secure", "samesite"]

def _extract_zap_xml(output):
    match = re.search(r"<OWASPZAPReport[\s\S]*?</OWASPZAPReport>", output)
    return match.group(0) if match else None

def _format_zap_report(output):
    xml_text = _extract_zap_xml(output)
    if not xml_text:
        return output.strip() or "ZAP completed with no output."

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return output.strip() or "ZAP completed, but the report could not be parsed."

    alerts = []
    for site in root.findall(".//site"):
        site_name = site.attrib.get("name", "Unknown site")
        for alert in site.findall("./alerts/alertitem"):
            risk = alert.findtext("riskdesc", "Unknown risk").split(" ")[0]
            name = alert.findtext("name") or alert.findtext("alert") or "Unnamed alert"
            confidence = alert.findtext("confidencedesc", "Unknown")
            count = alert.findtext("count", "1")
            solution_node = alert.find("solution")
            solution = " ".join(solution_node.itertext()).strip() if solution_node is not None else ""
            uri = alert.findtext("./instances/instance/uri", site_name)
            alerts.append({
                "risk": risk,
                "name": name,
                "confidence": confidence,
                "count": count,
                "uri": uri,
                "solution": solution,
            })

    if not alerts:
        return "ZAP scan completed.\nNo alerts were reported for the target."

    risk_order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
    alerts.sort(key=lambda item: risk_order.get(item["risk"], 4))

    lines = [
        "ZAP scan completed.",
        f"Alerts found: {len(alerts)}",
        "",
    ]
    for index, alert in enumerate(alerts[:12], start=1):
        lines.append(f"{index}. {alert['risk']}: {alert['name']}")
        lines.append(f"   Confidence: {alert['confidence']} | Instances: {alert['count']}")
        lines.append(f"   URL: {alert['uri']}")
        if alert["solution"]:
            lines.append(f"   Fix: {alert['solution'][:280]}")
        lines.append("")

    if len(alerts) > 12:
        lines.append(f"{len(alerts) - 12} more ZAP alerts were omitted from the summary.")

    return "\n".join(lines).strip()

def _zap_output_failed(output):
    lowered = output.lower()
    return (
        "permission denied: getsockopt" in lowered
        or "failed to attack the url" in lowered
        or (
            "zed attack proxy" in lowered
            and "owaspzapreport" not in lowered
            and "alerts" not in lowered
        )
    )

def _normalize_url(target):
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    return target

def _run_basic_passive_checks(target):
    url = _normalize_url(target)
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(
                parsed.hostname,
                parsed.port or 443,
                timeout=10,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10)

        conn.request("GET", path, headers={"User-Agent": "WebSecurityScanner/1.0"})
        response = conn.getresponse()
        headers = response.getheaders()
        response.read(1024)
        conn.close()
    except OSError as exc:
        if getattr(exc, "winerror", None) == 10013:
            return (
                "ZAP is unavailable, and Windows blocked the built-in HTTP check. "
                "Allow Python through Windows Defender Firewall, then retry the scan."
            )
        return f"ZAP is unavailable. Built-in passive checks failed: {exc}"
    except Exception as exc:
        return f"ZAP is unavailable. Built-in passive checks failed: {exc}"

    lower_headers = [(key.lower(), value) for key, value in headers]
    cookies = [value for key, value in lower_headers if key == "set-cookie"]
    findings = [
        "ZAP full scan is unavailable, so built-in basic passive checks were used.",
        f"HTTP status: {response.status} {response.reason}",
    ]

    if parsed.scheme != "https":
        findings.append("Warning: target is using HTTP instead of HTTPS.")

    if not cookies:
        findings.append("No cookies were set on the first response.")
    else:
        for cookie in cookies:
            missing_flags = [flag for flag in COOKIE_FLAGS if flag not in cookie.lower()]
            if missing_flags:
                findings.append(f"Cookie missing flags ({', '.join(missing_flags)}): {cookie.split(';')[0]}")

    return "\n".join(findings)

def run_zap(target, scan_id=None):
    try:
        target = _normalize_url(target)

        zap_cli = resolve_command(ZAP_CLI_ENV_VAR, ZAP_CLI_NAMES)
        if zap_cli:
            try:
                returncode, stdout, stderr = run_tracked_process(
                    scan_id,
                    zap_cli + ["quick-scan", target],
                    ZAP_TIMEOUT_SECONDS
                )
                output = stdout or stderr or "ZAP completed with no output."
                if _zap_output_failed(output):
                    return _run_basic_passive_checks(target)
                return _format_zap_report(output)
            except subprocess.TimeoutExpired:
                return f"ZAP Error: scan timed out after {ZAP_TIMEOUT_SECONDS} seconds."

        zap = resolve_command(ZAP_ENV_VAR, ZAP_NAMES, ZAP_PATHS)
        if not zap:
            return _run_basic_passive_checks(target)

        zap_dir = Path(zap[0]).parent
        zap_jars = sorted(zap_dir.glob("zap-*.jar"), reverse=True)
        if zap_jars:
            command = ["java", "-Xmx512m", "-jar", str(zap_jars[0]), "-cmd", "-quickurl", target, "-quickprogress"]
        else:
            command = zap + ["-cmd", "-quickurl", target, "-quickprogress"]

        try:
            returncode, stdout, stderr = run_tracked_process(
                scan_id,
                command,
                ZAP_TIMEOUT_SECONDS,
                cwd=str(zap_dir)
            )
            output = stdout or stderr or "ZAP completed with no output."
            if _zap_output_failed(output):
                return _run_basic_passive_checks(target)
            return _format_zap_report(output)
        except subprocess.TimeoutExpired:
            return f"ZAP Error: scan timed out after {ZAP_TIMEOUT_SECONDS} seconds."
    except Exception as e:
        return f"ZAP Error: {str(e)}"

