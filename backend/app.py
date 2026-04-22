from flask import Flask, request, jsonify
from scanner.orchestrator import run_all_scans

app = Flask(__name__)

@app.route('/')
def home():
    return "Web Security Scanner Running"

@app.route('/scan', methods=['POST'])
@app.route('/scan', methods=['POST'])
def scan():
    data = request.json
    target = data.get("url")

    results = run_all_scans(target)

    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True)