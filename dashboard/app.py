import json
import os
import re
import tempfile
from pathlib import Path
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from flask import Flask, render_template, jsonify, request

from security.ai_briefing import (
    BriefingError,
    generate_security_briefing,
    normalize_alert_severity,
)
from security.ai_assessment import generate_consolidated_assessment
from security.assessment_status import is_current_manual_assessment
from security.vulnerability_matcher import find_kev_candidates, normalize_name

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
IST = ZoneInfo("Asia/Kolkata")

SYSTEM_MAX_AGE = timedelta(minutes=10)
INTELLIGENCE_MAX_AGE = timedelta(hours=26)
NEWS_MAX_AGE = timedelta(hours=24)

# Assessment fields the dashboard page displays or counts. Add a field here
# before using it in the page's live refresh.
COMPACT_ASSESSMENT_FIELDS = (
    "package",
    "cve_id",
    "installed_version",
    "vulnerability_status",
    "investigation_priority",
)


def safe_http_url(value):
    """Return an absolute HTTP(S) URL, or None if it is unsafe or malformed."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None

    if any(
        char.isspace()
        or ord(char) < 0x20
        or ord(char) == 0x7f
        or char == "\\"
        for char in value
    ):
        return None

    try:
        parsed = urlsplit(value)

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.netloc
            or not parsed.hostname
        ):
            return None

        # Accessing .port also validates any supplied port.
        _ = parsed.port
    except ValueError:
        return None

    return value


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


def parse_timestamp(timestamp):
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=IST)

        return dt.astimezone(IST)

    except (ValueError, TypeError, AttributeError):
        return None


def parse_news_report_timestamp(report, list_field, count_field, record_fields):
    """Accept only timestamped report objects with a consistent record list."""
    if not isinstance(report, dict):
        return None
    records = report.get(list_field)
    count = report.get(count_field)
    if (
        not isinstance(records, list)
        or not isinstance(count, int)
        or isinstance(count, bool)
        or count != len(records)
        or not all(
            isinstance(record, dict)
            and all(
                isinstance(record.get(field), str) and bool(record[field].strip())
                for field in record_fields
            )
            for record in records
        )
    ):
        return None
    value = report.get("collected_at")
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(IST)


def format_ist(timestamp):
    dt = parse_timestamp(timestamp)

    if dt is None:
        return "N/A"

    return dt.strftime("%d %b %Y, %I:%M:%S %p IST")


def parse_news_date(timestamp):
    dt = parse_timestamp(timestamp)

    if dt is not None:
        return dt

    if not isinstance(timestamp, str) or not timestamp.strip():
        return datetime.min.replace(tzinfo=IST)

    for date_format in ("%B %d, %Y", "%B  %d, %Y"):
        try:
            dt = datetime.strptime(timestamp.strip(), date_format)
            return dt.replace(tzinfo=IST)
        except (ValueError, TypeError):
            continue

    return datetime.min.replace(tzinfo=IST)


def format_news_date(timestamp):
    if not timestamp:
        return "Date unavailable"

    dt = parse_timestamp(timestamp)

    if dt is not None:
        return dt.strftime("%d %b %Y, %I:%M %p IST")

    try:
        dt = datetime.strptime(timestamp.strip(), "%B %d, %Y")
        return dt.strftime("%d %b %Y")
    except (ValueError, TypeError, AttributeError):
        return timestamp


def get_service_status(system, update):
    now = datetime.now(IST)
    problems = []

    # Check system monitoring report freshness.
    scan_time = parse_timestamp(system.get("scan_time"))

    if scan_time is None:
        problems.append("System monitoring report missing or invalid")
    else:
        scan_age = now - scan_time

        if scan_age < timedelta(0):
            problems.append("System monitoring timestamp is in the future")
        elif scan_age > SYSTEM_MAX_AGE:
            problems.append("System monitoring report is stale")

    # Check intelligence update freshness and overall result.
    update_time = parse_timestamp(update.get("timestamp_utc"))

    if update_time is None:
        problems.append("Intelligence update timestamp missing or invalid")
    else:
        update_age = now - update_time

        if update_age < timedelta(0):
            problems.append("Intelligence update timestamp is in the future")
        elif update_age > INTELLIGENCE_MAX_AGE:
            problems.append("Intelligence update is stale")

    if update.get("overall_status") != "SUCCESS":
        problems.append("Intelligence update did not complete successfully")

    # Check collector results.
    collectors = update.get("collectors", {})
    if not isinstance(collectors, dict):
        collectors = {}

    collector_total = collectors.get("total", 0)
    collector_success = collectors.get("successful", 0)

    if (
        not isinstance(collector_total, int)
        or not isinstance(collector_success, int)
        or collector_total <= 0
        or collector_success != collector_total
    ):
        problems.append("One or more intelligence collectors failed")

    # Check processing pipeline results.
    pipeline = update.get("pipeline", {})
    if not isinstance(pipeline, dict):
        pipeline = {}

    pipeline_total = pipeline.get("total", 0)
    pipeline_success = pipeline.get("successful", 0)

    if (
        not isinstance(pipeline_total, int)
        or not isinstance(pipeline_success, int)
        or pipeline_total <= 0
        or pipeline_success != pipeline_total
    ):
        problems.append("One or more intelligence pipeline stages failed")

    if problems:
        return {
            "service_status": "PARTIAL",
            "service_message": "; ".join(problems)
        }

    return {
        "service_status": "ONLINE",
        "service_message": "System monitoring and threat intelligence are operating normally"
    }


def alert_field(value, missing="Not recorded"):
    """Return display text for an alert field that may be absent or malformed."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return missing
    return str(value).strip() or missing


def get_alert_details(alerts):
    """Prepare alerts for display, most severe first; skip malformed entries."""
    details = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue

        # Process alerts have no protocol or port, so nothing is missing.
        missing_network = (
            "Not applicable"
            if alert.get("type") in ("HIGH_CPU", "HIGH_MEMORY")
            else "Not recorded"
        )
        details.append({
            "type": alert_field(alert.get("type")),
            "severity": normalize_alert_severity(alert.get("severity")),
            "protocol": alert_field(alert.get("protocol"), missing_network),
            "port": alert_field(alert.get("port"), missing_network),
            "process": alert_field(alert.get("process")),
            "message": alert_field(alert.get("message")),
        })

    order = ("WARNING", "UNKNOWN", "INFO")
    return sorted(details, key=lambda item: order.index(item["severity"]))


def summarize_alerts(total, details):
    """Return the alert total with its severity breakdown."""
    counts = {"WARNING": 0, "INFO": 0, "UNKNOWN": 0}
    for item in details:
        counts[item["severity"]] += 1

    summary = f"{total} ({counts['WARNING']} WARNING / {counts['INFO']} INFO"
    if counts["UNKNOWN"]:
        summary += f" / {counts['UNKNOWN']} UNKNOWN"
    return summary + ")"


def get_dashboard_data():

    nvd = load_json("nvd_report.json")
    kev = load_json("kev_report.json")
    attack = load_json("attack_report.json")
    inventory = load_json("software_inventory.json")
    risk = load_json("risk_report.json")
    manual_assessment = load_json("manual_assessment_status.json")
    system = load_json("system_report.json")
    update = load_json("intelligence_update_status.json")

    news_report = load_json("combined_cyber_news_report.json")
    news_articles = get_records(news_report, "articles")
    news_collection_time = parse_news_report_timestamp(
        news_report, "articles", "total_articles", ("title", "source", "url")
    )
    rss_report = load_json("cyber_news_report.json")
    certin_report = load_json("certin_report.json")
    source_times = (
        parse_news_report_timestamp(
            rss_report, "articles", "total_articles", ("title", "source", "url")
        ),
        parse_news_report_timestamp(
            certin_report, "advisories", "total_advisories", ("id", "title", "url")
        ),
        news_collection_time,
    )
    news_update = update.get("news", {})
    if not isinstance(news_update, dict):
        news_update = {}
    news_now = datetime.now(IST)
    source_ages = [news_now - timestamp for timestamp in source_times if timestamp is not None]
    sources_fresh = (
        all(timestamp is not None for timestamp in source_times)
        and all(timedelta(0) <= age <= NEWS_MAX_AGE for age in source_ages)
    )
    status_value = news_update.get("status")
    feed_states = rss_report.get("feed_status", []) if isinstance(rss_report, dict) else []
    rss_partial = (
        isinstance(rss_report, dict)
        and (
            rss_report.get("collection_status") == "PARTIAL"
            or (
                isinstance(feed_states, list)
                and any(
                    isinstance(feed, dict) and feed.get("status") == "FAILED"
                    for feed in feed_states
                )
            )
        )
    )
    if status_value in {"FAILED", "UPDATE_FAILED"}:
        news_status = "UPDATE FAILED"
    elif not sources_fresh:
        news_status = "STALE"
    elif status_value == "PARTIAL" or rss_partial:
        news_status = "PARTIAL"
    else:
        news_status = "CURRENT"

    nvd_records = get_records(nvd, "vulnerabilities")
    kev_records = get_records(kev, "vulnerabilities")
    attack_records = get_records(attack, "techniques")

    software_records = get_records(inventory, "software")

    software_total = (
        inventory.get("total_packages", len(software_records))
        if isinstance(inventory, dict)
        else len(software_records)
    )

    assessments = get_records(risk, "assessments")

    network = system.get("network", {})
    process_monitoring = system.get("process_monitoring", {})
    security_analysis = system.get("security_analysis", {})

    if not isinstance(network, dict):
        network = {}

    if not isinstance(process_monitoring, dict):
        process_monitoring = {}

    if not isinstance(security_analysis, dict):
        security_analysis = {}

    network_endpoints = network.get(
        "total_network_endpoints",
        len(network.get("ports", []))
    )

    process_total = process_monitoring.get("total_processes", 0)

    alert_records = security_analysis.get("alerts")
    alerts_available = isinstance(alert_records, list)
    if not alerts_available:
        alert_records = []

    alerts = security_analysis.get("total_alerts", len(alert_records))
    alert_details = get_alert_details(alert_records)

    confirmed = sum(
        1 for item in assessments
        if isinstance(item, dict)
        and item.get("confirmed_vulnerable") is True
    )

    collectors = update.get("collectors", {})
    pipeline = update.get("pipeline", {})

    if not isinstance(collectors, dict):
        collectors = {}

    if not isinstance(pipeline, dict):
        pipeline = {}

    collector_results = collectors.get("results", [])
    pipeline_results = pipeline.get("results", [])

    if not isinstance(collector_results, list):
        collector_results = []

    if not isinstance(pipeline_results, list):
        pipeline_results = []

    risk_stage = next(
        (
            item for item in pipeline_results
            if isinstance(item, dict)
            and item.get("module") == "security.risk_engine"
        ),
        None,
    )

    update_time = parse_timestamp(update.get("timestamp_utc"))
    report_time = (
        parse_timestamp(risk.get("generated_at"))
        if isinstance(risk, dict)
        else None
    )
    freshness_time = report_time or update_time
    now = datetime.now(IST)

    def timestamp_is_fresh(timestamp):
        if timestamp is None:
            return False
        age = now - timestamp
        return timedelta(0) <= age <= INTELLIGENCE_MAX_AGE

    manual_current = is_current_manual_assessment(
        manual_assessment, risk, now, INTELLIGENCE_MAX_AGE
    )

    risk_stale = (
        update.get("overall_status") != "SUCCESS"
        or risk_stage is None
        or risk_stage.get("status") != "SUCCESS"
        or not timestamp_is_fresh(update_time)
        or not timestamp_is_fresh(freshness_time)
    ) and not manual_current

    # Sort news by actual publication date, newest first.
    news_articles = sorted(
        news_articles,
        key=lambda item: parse_news_date(item.get("published"))
        if isinstance(item, dict) else datetime.min.replace(tzinfo=IST),
        reverse=True
    )

    latest_news = []

    for article in news_articles[:20]:
        if not isinstance(article, dict):
            continue

        latest_news.append({
            **article,
            "url": safe_http_url(article.get("url")),
            "display_date": format_news_date(article.get("published"))
        })

    india_advisories = sum(
        1 for item in news_articles
        if isinstance(item, dict)
        and item.get("category") == "OFFICIAL_ADVISORY"
    )

    global_news = sum(
        1 for item in news_articles
        if isinstance(item, dict)
        and item.get("category") != "OFFICIAL_ADVISORY"
    )

    service = get_service_status(system, update)

    return {
        "nvd_total": nvd.get(
            "total_cves", len(nvd_records)
        ),
        "kev_total": kev.get(
            "total_vulnerabilities", len(kev_records)
        ),
        "attack_total": attack.get(
            "total_techniques", len(attack_records)
        ),
        "software_total": software_total,

        "risk_total": len(assessments),
        "confirmed": confirmed,
        "risk_stale": risk_stale,
        "alerts": alerts,
        "alert_details": alert_details,
        "alert_summary": summarize_alerts(alerts, alert_details),
        "alerts_available": alerts_available,

        "network_endpoints": network_endpoints,
        "ports": network.get("ports", []),
        "process_total": process_total,
        "scan_time": format_ist(system.get("scan_time")),

        "update_status": update.get(
            "overall_status", "UNKNOWN"
        ),
        "update_timestamp": update.get(
            "timestamp_utc", "N/A"
        ),

        "collector_results": collector_results,
        "collector_success": collectors.get("successful", 0),
        "collector_total": collectors.get("total", 0),

        "pipeline_results": pipeline_results,
        "pipeline_success": pipeline.get("successful", 0),
        "pipeline_total": pipeline.get("total", 0),

        "service_status": service["service_status"],
        "service_message": service["service_message"],

        "assessments": assessments,

        "news_articles": latest_news,
        "news_total": len(news_articles),
        "news_collection_time": format_ist(news_collection_time.isoformat()) if news_collection_time else "N/A",
        "news_status": news_status,
        "india_advisories": india_advisories,
        "global_news": global_news
    }


def assess_remote_packages(packages, hostname):
    """Run simplified vulnerability assessment on remote packages."""
    # Convert remote packages to inventory format
    software = [
        {"name": p.get("name", ""), "version": p.get("version", ""), "source_package": p.get("name", "")}
        for p in packages if p.get("name")
    ]

    # Load KEV data
    kev_data = load_json("kev_report.json")
    if not kev_data:
        return []

    # Find candidates matching KEV
    candidates = find_kev_candidates(software, kev_data)
    if not candidates:
        return []

    # Load Debian tracker for version checking
    tracker_path = REPORT_DIR / "debian_security_report.json"
    tracker_data = {}
    try:
        with open(tracker_path, "r", encoding="utf-8") as f:
            tracker_data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        pass

    # Build tracker index (CVE -> {package -> fixed_version})
    tracker_index = {}
    for finding in tracker_data.get("findings", []):
        cve = finding.get("cve_id")
        pkg = finding.get("package")
        fixed = finding.get("fixed_version")
        if cve and pkg:
            if cve not in tracker_index:
                tracker_index[cve] = {}
            tracker_index[cve][pkg] = fixed

    # Assess each candidate
    assessments = []
    for candidate in candidates:
        cve_id = candidate.get("cve_id", "")
        pkg_name = normalize_name(candidate.get("package", ""))
        installed = candidate.get("installed_version", "")

        # Check tracker
        tracker_info = tracker_index.get(cve_id, {})
        fixed_version = tracker_info.get(pkg_name) or tracker_info.get(candidate.get("source_package", ""))

        # Determine status
        if fixed_version:
            # Simple version comparison (not fully accurate but useful)
            status = "vulnerable" if installed < fixed_version else "fixed"
        else:
            status = "investigation_required"

        assessments.append({
            "package": candidate.get("package"),
            "cve_id": cve_id,
            "installed_version": installed,
            "fixed_version": fixed_version or "unknown",
            "vulnerability_status": status,
            "investigation_priority": "HIGH" if status == "vulnerable" else "MEDIUM",
            "kev_listed": True,
            "confirmed_vulnerable": status == "vulnerable",
        })

    # Save assessment
    REMOTE_REPORT_DIR.mkdir(parents=True, exist_ok=True)
    assessment_path = REMOTE_REPORT_DIR / f"{hostname}_risk.json"
    with open(assessment_path, "w", encoding="utf-8") as f:
        json.dump({"assessments": assessments, "generated_at": datetime.now().astimezone().isoformat()}, f, indent=2)

    return assessments


def compact_dashboard_data(data):
    """Return a copy with only the assessment fields the page needs."""
    return {
        **data,
        "assessments": [
            {
                field: item[field]
                for field in COMPACT_ASSESSMENT_FIELDS
                if field in item
            }
            if isinstance(item, dict) else item
            for item in data["assessments"]
        ],
    }


def get_remote_dashboard_data(hostname):
    """Return dashboard data from remote agent report."""
    report_path = REMOTE_REPORT_DIR / f"{hostname}.json"
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            remote = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        remote = {}
    if not remote:
        return get_dashboard_data()

    # Agent sends same format as local system_report.json
    network = remote.get("network", {})
    process_mon = remote.get("process_monitoring", {})
    security = remote.get("security_analysis", {})
    software = remote.get("software", {})
    system_info = remote.get("system_info", {})

    ports = network.get("ports", [])
    processes = process_mon.get("processes", [])
    alerts = security.get("alerts", [])
    packages = software.get("packages", [])

    scan_time = remote.get("scan_time", "")
    formatted_time = format_ist(scan_time)

    return {
        "scan_time": formatted_time,
        "remote_host": hostname,
        "is_remote": True,
        "hostname": remote.get("hostname", hostname),

        # System info
        "system_info": system_info,
        "kernel": system_info.get("kernel", ""),
        "os": system_info.get("os", ""),
        "uptime": system_info.get("uptime", ""),

        # Metrics
        "software_total": software.get("total_packages", len(packages)),
        "network_endpoints": network.get("total_network_endpoints", len(ports)),
        "process_total": process_mon.get("total_processes", len(processes)),

        # Details for display
        "ports": ports,
        "processes": processes[:50],  # Limit for display
        "packages": packages[:100],   # Limit for display

        "alerts": security.get("total_alerts", len(alerts)),
        "alert_details": get_alert_details(alerts),
        "alert_summary": summarize_alerts(len(alerts), get_alert_details(alerts)),
        "alerts_available": isinstance(alerts, list),

        # Load remote assessment if available
        **_load_remote_assessments(hostname),

        # Share news from local collection
        **_load_shared_news(),

        "service_status": "ONLINE",
        "service_message": f"Agent report from {hostname}",

        # Show host's pipeline status (intel is shared)
        **_load_host_pipeline_status(),
    }


def _load_host_pipeline_status():
    """Load intelligence pipeline status from host."""
    update = load_json("intelligence_update_status.json")
    if not isinstance(update, dict):
        update = {}

    collectors = update.get("collectors", {})
    pipeline = update.get("pipeline", {})
    if not isinstance(collectors, dict):
        collectors = {}
    if not isinstance(pipeline, dict):
        pipeline = {}

    return {
        "update_status": update.get("overall_status", "UNKNOWN"),
        "update_timestamp": update.get("timestamp_utc", ""),
        "collector_success": collectors.get("successful", 0),
        "collector_total": collectors.get("total", 0),
        "pipeline_success": pipeline.get("successful", 0),
        "pipeline_total": pipeline.get("total", 0),
    }


def _load_remote_assessments(hostname):
    """Load vulnerability assessments for remote host."""
    assessment_path = REMOTE_REPORT_DIR / f"{hostname}_risk.json"
    try:
        with open(assessment_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        assessments = data.get("assessments", [])
        confirmed = sum(1 for a in assessments if a.get("confirmed_vulnerable"))
        return {
            "assessments": assessments,
            "risk_total": len(assessments),
            "confirmed": confirmed,
            "risk_stale": False,
        }
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {
            "assessments": [],
            "risk_total": 0,
            "confirmed": 0,
            "risk_stale": True,
        }


def _load_shared_news():
    """Load news articles (shared across all hosts)."""
    news_report = load_json("combined_cyber_news_report.json")
    news_articles = get_records(news_report, "articles")

    # Load intel totals
    nvd = load_json("nvd_report.json")
    kev = load_json("kev_report.json")
    attack = load_json("attack_report.json")

    nvd_records = get_records(nvd, "vulnerabilities")
    kev_records = get_records(kev, "vulnerabilities")
    attack_records = get_records(attack, "techniques")

    # Sort and format news
    news_articles = sorted(
        news_articles,
        key=lambda item: parse_news_date(item.get("published"))
        if isinstance(item, dict) else datetime.min.replace(tzinfo=IST),
        reverse=True
    )

    latest_news = []
    for article in news_articles[:20]:
        if isinstance(article, dict):
            latest_news.append({
                **article,
                "url": safe_http_url(article.get("url")),
                "display_date": format_news_date(article.get("published"))
            })

    return {
        "nvd_total": nvd.get("total_cves", len(nvd_records)) if isinstance(nvd, dict) else 0,
        "kev_total": kev.get("total_vulnerabilities", len(kev_records)) if isinstance(kev, dict) else 0,
        "attack_total": attack.get("total_techniques", len(attack_records)) if isinstance(attack, dict) else 0,
        "news_articles": latest_news,
        "news_total": len(news_articles),
        "news_status": "SHARED",
        "news_collection_time": "Shared from host",
    }


@app.route("/")
def dashboard():
    return render_template(
        "index.html",
        data=get_dashboard_data()
    )


@app.route("/api/dashboard")
def dashboard_api():
    host_mode = request.args.get("host", "local")
    if host_mode != "local" and REMOTE_REPORT_DIR.is_dir():
        report_path = REMOTE_REPORT_DIR / f"{host_mode}.json"
        if report_path.is_file():
            data = get_remote_dashboard_data(host_mode)
        else:
            data = get_dashboard_data()
    else:
        data = get_dashboard_data()
    if request.args.get("view") == "compact":
        data = compact_dashboard_data(data)
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/api/security-briefing", methods=["POST"])
def security_briefing_api():
    if not request.is_json:
        return jsonify({"error": "Send an empty JSON request to generate a briefing."}), 415

    request_body = request.get_json(silent=True)
    if not isinstance(request_body, dict) or set(request_body) - {"host"}:
        return jsonify({"error": "Only the selected host may be specified."}), 400

    host = request_body.get("host", "local")
    if not isinstance(host, str) or not host or (host != "local" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", host)):
        return jsonify({"error": "Invalid host selection."}), 400

    briefing_dir = REPORT_DIR
    temporary_reports = None
    if host != "local":
        remote_path = REMOTE_REPORT_DIR / f"{host}.json"
        try:
            remote_path.resolve().relative_to(REMOTE_REPORT_DIR.resolve())
            with remote_path.open("r", encoding="utf-8") as source:
                remote = json.load(source)
        except FileNotFoundError:
            return jsonify({"error": f"No remote report is available for {host}. The local briefing was not used."}), 404
        except (OSError, json.JSONDecodeError, ValueError):
            return jsonify({"error": f"The remote report for {host} is invalid or unavailable."}), 422

        if not isinstance(remote, dict) or not isinstance(remote.get("scan_time"), str):
            return jsonify({"error": f"The remote report for {host} is missing required monitoring data."}), 422

        software = remote.get("software")
        if not isinstance(software, dict) or not isinstance(software.get("packages"), list):
            return jsonify({"error": f"The remote report for {host} is missing its software inventory."}), 422

        temporary_reports = tempfile.TemporaryDirectory(prefix="eaglewatch-briefing-")
        briefing_dir = Path(temporary_reports.name)
        system_report = {
            "scan_time": remote["scan_time"],
            "network": remote.get("network", {}),
            "process_monitoring": remote.get("process_monitoring", {}),
            "security_analysis": remote.get("security_analysis", {}),
        }
        inventory_report = {
            "collected_at": remote["scan_time"],
            "total_packages": software.get("total_packages", len(software["packages"])),
            "software": software["packages"],
        }
        (briefing_dir / "system_report.json").write_text(json.dumps(system_report), encoding="utf-8")
        (briefing_dir / "software_inventory.json").write_text(json.dumps(inventory_report), encoding="utf-8")

    origin = request.headers.get("Origin")
    if origin:
        origin_parts = urlsplit(origin)
        app_origin = urlsplit(request.host_url)
        if (
            origin_parts.scheme.lower() != app_origin.scheme.lower()
            or origin_parts.netloc.lower() != app_origin.netloc.lower()
        ):
            return jsonify({"error": "Cross-origin briefing requests are not allowed."}), 403

    try:
        briefing = generate_security_briefing(briefing_dir)
        briefing["host"] = host
    except BriefingError as error:
        status_code = {
            "not_configured": 503,
            "quota": 429,
            "timeout": 504,
            "unavailable": 503,
            "invalid_response": 502,
            "api_error": 502,
        }.get(error.code, 502)
        return jsonify({
            "error": error.public_message,
            "error_code": error.code,
        }), status_code

    finally:
        if temporary_reports is not None:
            temporary_reports.cleanup()

    response = jsonify(briefing)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/api/ai-assessment", methods=["POST"])
def ai_assessment_api():
    if not request.is_json:
        return jsonify({"error": "Send an empty JSON request to analyze current reports."}), 415
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request format."}), 400
    origin = request.headers.get("Origin")
    if origin:
        origin_parts = urlsplit(origin)
        app_origin = urlsplit(request.host_url)
        if (origin_parts.scheme.lower() != app_origin.scheme.lower()
                or origin_parts.netloc.lower() != app_origin.netloc.lower()):
            return jsonify({"error": "Cross-origin assessment requests are not allowed."}), 403

    # Check if requesting remote host assessment
    host = body.get("host", "local") if body else "local"
    if host != "local" and REMOTE_REPORT_DIR.is_dir():
        report_path = REMOTE_REPORT_DIR / f"{host}.json"
        if report_path.is_file():
            result = generate_remote_ai_assessment(host)
            response = jsonify(result)
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response

    result = generate_consolidated_assessment(REPORT_DIR)
    response = jsonify(result)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def generate_remote_ai_assessment(hostname):
    """Generate assessment for remote host using its data (no external AI call)."""
    report_path = REMOTE_REPORT_DIR / f"{hostname}.json"
    risk_path = REMOTE_REPORT_DIR / f"{hostname}_risk.json"

    try:
        with open(report_path, "r", encoding="utf-8") as f:
            remote = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"error": "Remote report not found", "status": "ERROR"}

    assessments = []
    try:
        with open(risk_path, "r", encoding="utf-8") as f:
            assessments = json.load(f).get("assessments", [])
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    network = remote.get("network", {})
    process_mon = remote.get("process_monitoring", {})
    security = remote.get("security_analysis", {})
    software = remote.get("software", {})
    system_info = remote.get("system_info", {})

    alerts = security.get("alerts", [])
    ports = network.get("ports", [])

    confirmed = sum(1 for a in assessments if a.get("confirmed_vulnerable"))
    investigation = sum(1 for a in assessments if "investigation" in a.get("vulnerability_status", "").lower())
    wildcard = sum(1 for p in ports if p.get("local_address") in ["0.0.0.0", "::", "*"])
    alert_types = list(set(a.get("type", "UNKNOWN") for a in alerts))

    return {
        "status": "SUCCESS",
        "provider": "Local Analysis",
        "model": f"Remote: {hostname}",
        "source_backed_evidence": [
            {"evidence_id": "SYSTEM", "source_report": "remote_agent",
             "facts": {"packages": software.get("total_packages", 0), "ports": len(ports), "processes": process_mon.get("total_processes", 0)}},
            {"evidence_id": "SECURITY", "source_report": "remote_risk",
             "facts": {"candidates": len(assessments), "confirmed": confirmed, "alerts": len(alerts)}},
        ],
        "ai_interpretation": [
            f"Remote host '{hostname}' running {system_info.get('os', 'unknown OS')}",
            f"{len(assessments)} vulnerability candidates ({confirmed} confirmed, {investigation} need investigation)",
            f"{len(ports)} listening ports ({wildcard} bound to all interfaces)",
            f"{len(alerts)} active alerts" + (f": {', '.join(alert_types)}" if alert_types else ""),
        ],
        "conflicting_or_incomplete_evidence": [
            "Remote assessment uses simplified KEV matching",
        ] if assessments else [],
        "unknown_conditions": [x for x in [
            f"{wildcard} wildcard-bound services may be externally accessible" if wildcard else None,
        ] if x],
        "recommended_next_steps": [
            "Review vulnerability candidates, prioritizing KEV-listed items" if assessments else "No vulnerability candidates found",
            f"Investigate {len(alerts)} active alerts" if alerts else "No active alerts requiring attention",
            f"Review {wildcard} wildcard-bound services" if wildcard else "Network exposure looks minimal",
            "Keep remote agent running for continuous monitoring",
        ],
        "disclaimer": f"Analysis of remote agent data from {hostname}.",
    }


REMOTE_REPORT_DIR = REPORT_DIR / "remote"


@app.route("/api/agent-report", methods=["POST"])
def agent_report_api():
    """Receive system report from remote agent."""
    token = request.headers.get("X-Agent-Token", "")
    expected = app.config.get("AGENT_TOKEN") or os.environ.get("EAGLEWATCH_AGENT_TOKEN", "")
    if not expected or token != expected:
        return jsonify({"error": "Invalid or missing agent token"}), 401

    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid report format"}), 400

    hostname = data.get("hostname", "").strip()
    if not hostname or "/" in hostname or hostname.startswith("."):
        return jsonify({"error": "Invalid hostname"}), 400

    REMOTE_REPORT_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REMOTE_REPORT_DIR / f"{hostname}.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    # Run vulnerability assessment on remote packages
    packages = data.get("software", {}).get("packages", [])
    if packages:
        try:
            assessments = assess_remote_packages(packages, hostname)
            return jsonify({"success": True, "hostname": hostname, "assessments": len(assessments)})
        except Exception:
            pass  # Assessment failed, but report saved

    return jsonify({"success": True, "hostname": hostname})


@app.route("/api/remote-hosts")
def remote_hosts_api():
    """List available remote host reports."""
    if not REMOTE_REPORT_DIR.is_dir():
        return jsonify({"hosts": []})
    # Exclude _risk.json assessment files
    hosts = [p.stem for p in REMOTE_REPORT_DIR.glob("*.json") if not p.stem.endswith("_risk")]
    return jsonify({"hosts": sorted(hosts)})


if __name__ == "__main__":
    app.run(
        host=os.environ.get("FLASK_HOST", "127.0.0.1"),
        port=int(os.environ.get("FLASK_PORT", 5000)),
        debug=False
    )
