from flask import Flask, jsonify, request
import sqlite3

app = Flask(__name__)


@app.get("/")
def home():
    return "Vulnerable test app running", 200


@app.get("/reflect")
def reflect():
    value = request.args.get("q", "")
    # Intentional insecure behavior for local security testing.
    return f"<h1>Search</h1><div>{value}</div>", 200


@app.get("/user")
def user_lookup():
    username = request.args.get("name", "")

    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (name TEXT, role TEXT)")
    cur.execute("INSERT INTO users VALUES ('admin', 'owner')")
    cur.execute("INSERT INTO users VALUES ('guest', 'viewer')")

    # Intentional SQL injection risk for demonstration.
    query = f"SELECT name, role FROM users WHERE name = '{username}'"
    rows = cur.execute(query).fetchall()
    conn.close()

    return jsonify({"query": query, "rows": rows}), 200


@app.get("/health")
def health():
    return jsonify({"status": "ok", "app": "vuln-flask"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)
