from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/')
def home():
    return "Web Security Scanner Running"

@app.route('/scan', methods=['POST'])
def scan():
    data = request.json
    target = data.get("url")

    return jsonify({
        "message": "Scan started",
        "target": target
    })

if __name__ == "__main__":
    app.run(debug=True)