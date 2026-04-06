import os

from flask import Flask, render_template
import json

app = Flask(__name__)

@app.route("/")
def dashboard():
    alerts = []
    alerts_path = os.environ.get("ALERTS_PATH", "alerts.jsonl")
    try:
        with open(alerts_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass

    alerts.reverse()
    return render_template("dashboard.html", alerts=alerts)

if __name__ == "__main__":
    # Safer defaults for local demo.
    app.run(host="127.0.0.1", port=5000, debug=False)
