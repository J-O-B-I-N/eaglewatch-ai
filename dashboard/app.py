
import json
from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo

from flask import Flask, render_template

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
IST = ZoneInfo("Asia/Kolkata")


def load_json(filename, default=None):
    if default is None:
        default = {}

    try:
        with open(REPORT_DIR / filename, "r", encoding="utf-8") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def get_records(data, key):
    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        records = data.get(key, [])
        return records if isinstance(records, list) else []

    return []


def format_ist(timestamp):
    if not timestamp:
        return "N/A"

    try:
        dt = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=IST)

        return dt.astimezone(IST).strftime(
            "%d %b %Y, %I:%M:%S %p IST"
        )
    except (ValueError, TypeError):
        return "N/A"


@app.route("/")
def dashboard():

    # Load reports
    nvd = load_json("nvd_report.json")
    kev = load_json("kev_report.json")
    attack = load_json("attack_report.json")
    inventory = load_json("software_inventory.json")
    risk = load_json("risk_report.json")
    system = load_json("system_report.json")
    update = load_json("intelligence_update_status.json")

    # Extract intelligence records
    nvd_records = get_records(nvd, "vulnerabilities")
    kev_records = get_records(kev, "vulnerabilities")
    attack_records = get_records(attack, "techniques")

    # Extract software inventory
    software_records = get_records(inventory, "packages")

    software_total = (
        inventory.get("total_packages", len(software_records))
        if isinstance(inventory, dict)
        else len(software_records)
    )

    # Extract risk assessments
    assessments = get_records(risk, "assessments")

    # System monitoring
    network = system.get("network", {})
    process_monitoring = system.get("process_monitoring", {})
    security_analysis = system.get("security_analysis", {})

    network_endpoints = network.get(
        "total_network_endpoints",
        len(network.get("ports", []))
    )

    process_total = process_monitoring.get(
        "total_processes", 0
    )

    alerts = security_analysis.get(
        "total_alerts",
        len(security_analysis.get("alerts", []))
    )

    confirmed = sum(
        1 for item in assessments
        if item.get("confirmed") is True
    )

    # Intelligence update status
    collectors = update.get("collectors", {})
    pipeline = update.get("pipeline", {})

    collector_results = collectors.get("results", [])
    pipeline_results = pipeline.get("results", [])

    if not isinstance(collector_results, list):
        collector_results = []

    if not isinstance(pipeline_results, list):
        pipeline_results = []

    # Dashboard data
    data = {
        "nvd_total": nvd.get("total_cves", len(nvd_records)),
        "kev_total": kev.get(
            "total_vulnerabilities", len(kev_records)
        ),
        "attack_total": attack.get(
            "total_techniques", len(attack_records)
        ),
        "software_total": software_total,

        "risk_total": len(assessments),
        "confirmed": confirmed,
        "alerts": alerts,

        "network_endpoints": network_endpoints,
        "process_total": process_total,
        "scan_time": format_ist(system.get("scan_time")),

        "update_status": update.get("overall_status", "UNKNOWN"),
        "update_timestamp": update.get("timestamp_utc", "N/A"),

        "collector_results": collector_results,
        "collector_success": collectors.get("successful", 0),
        "collector_total": collectors.get("total", 0),

        "pipeline_results": pipeline_results,
        "pipeline_success": pipeline.get("successful", 0),
        "pipeline_total": pipeline.get("total", 0),

        "assessments": assessments
    }

    return render_template("index.html", data=data)


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
