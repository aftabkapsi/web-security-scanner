from pathlib import Path

from flask import Flask, request, jsonify, render_template
from scanner.orchestrator import run_all_scans

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = Flask(__name__, template_folder=str(FRONTEND_DIR))

@app.route('/')
def home():
    return render_template("index.html")
    
@app.route('/scan', methods=['POST'])
def scan():
    try:
        data = request.get_json(silent=True) or {}
        target = (data.get("url") or "").strip()

        if not target:
            return jsonify({"error": "No URL provided"}), 400

        results = run_all_scans(target)
        return jsonify(results)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=False)
