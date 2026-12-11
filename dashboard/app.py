
from flask import Flask, render_template
from pathlib import Path
import json

app = Flask(__name__)

REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"


def load_report(filename):
    path = REPORT_DIR / filename

    if not path.exists():
        return {}

    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return {}


@app.route("/")
def dashboard():
    nvd = load_report("nvd_report.json")
    kev = load_report("kev_report.json")
    attack = load_report("attack_report.json")
    inventory = load_report("software_inventory.json")
    risk = load_report("risk_report.json")
    system = load_report("system_report.json")

    data = {
        "nvd_total": nvd.get("total_cves", 0),
        "kev_total": kev.get("total_vulnerabilities", 0),
        "attack_total": attack.get("total_techniques", 0),
        "software_total": inventory.get("total_packages", 0),
        "risk_total": risk.get("total_assessments", 0),
        "confirmed": risk.get("confirmed_vulnerabilities", 0),
        "alerts": system.get("security_analysis", {}).get(
            "total_alerts", 0
        ),
        "assessments": risk.get("assessments", [])[:10]
    }

    return render_template("index.html", data=data)


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
