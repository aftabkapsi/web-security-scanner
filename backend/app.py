from flask import Flask, request, jsonify
from scanner.orchestrator import run_all_scans

app = Flask(__name__)

@app.route('/')
def home():
    return """
    <h2>Web Security Scanner</h2>
    <input id='url' placeholder='Enter URL'>
    <button onclick='scan()'>Scan</button>
    <pre id='output'></pre>

    <script>
    function scan() {
        fetch('/scan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                url: document.getElementById('url').value
            })
        })
        .then(res => res.json())
        .then(data => {
            document.getElementById('output').textContent =
                JSON.stringify(data, null, 2);
        });
    }
    </script>
    """
    
@app.route('/scan', methods=['POST'])
def scan():
    try:
        data = request.json
        target = data.get("url")

        if not target:
            return jsonify({"error": "No URL provided"}), 400

        results = run_all_scans(target)
        return jsonify(results)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=False)