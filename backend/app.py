import os
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, request, jsonify, render_template
try:
    from scanner.orchestrator import run_all_scans, scanner_status, cancel_scan
except ModuleNotFoundError:
    from backend.scanner.orchestrator import run_all_scans, scanner_status, cancel_scan

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
ALLOWED_SCHEMES = {"http", "https"}
BLOCK_PRIVATE_TARGETS = os.environ.get("BLOCK_PRIVATE_TARGETS", "").lower() in {"1", "true", "yes"}

app = Flask(__name__, template_folder=str(FRONTEND_DIR))
app.config["TEMPLATES_AUTO_RELOAD"] = True

def normalize_target(value):
    target = (value or "").strip()
    if not target:
        raise ValueError("No URL provided")

    parsed = urlparse(target if "://" in target else f"https://{target}")
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only http and https targets are supported")
    if not parsed.hostname:
        raise ValueError("Enter a valid hostname or URL")
    if parsed.hostname.strip().startswith("-"):
        raise ValueError("Hostname cannot start with a dash to prevent argument injection")

    if BLOCK_PRIVATE_TARGETS:
        import ipaddress
        import socket

        host = parsed.hostname
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                raise ValueError("Local or private network targets are blocked")
        except ValueError as exc:
            if "blocked" in str(exc):
                raise

        try:
            for info in socket.getaddrinfo(host, None):
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                    raise ValueError("Local or private network targets are blocked")
        except socket.gaierror:
            raise ValueError("Could not resolve the target hostname")

    netloc = parsed.netloc or parsed.path.split("/")[0]
    path = parsed.path if parsed.netloc else ""
    normalized = parsed._replace(scheme=parsed.scheme, netloc=netloc, path=path).geturl()
    return normalized

@app.route('/')
def home():
    return render_template("index.html")
    
@app.route('/scan', methods=['POST'])
def scan():
    try:
        data = request.get_json(silent=True) or {}
        target = normalize_target(data.get("url"))
        selected_scanners = data.get("scanners")
        scan_id = data.get("scan_id")

        results = run_all_scans(target, selected_scanners, scan_id)
        return jsonify(results)

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/cancel', methods=['POST'])
def cancel():
    try:
        data = request.get_json(silent=True) or {}
        scan_id = data.get("scan_id")
        if not scan_id:
            return jsonify({"error": "No scan_id provided"}), 400
        cancel_scan(scan_id)
        return jsonify({"status": "cancelled"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/status')
def status():
    return jsonify(scanner_status())

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    app.run(debug=False, port=port)

