from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/")
def home():
    return "Simple Test Site Running", 200


@app.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.get("/about")
def about():
    return jsonify({"app": "simple-test-site", "purpose": "safe local scan target"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
