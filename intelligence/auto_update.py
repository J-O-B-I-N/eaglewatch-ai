
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"

COLLECTORS = [
    {
        "name": "NVD",
        "module": "intelligence.nvd_collector",
        "report": "nvd_report.json",
        "delay_after": 35,
    },
    {
        "name": "CISA KEV",
        "module": "intelligence.kev_collector",
        "report": "kev_report.json",
        "delay_after": 0,
    },
    {
        "name": "MITRE ATT&CK",
        "module": "intelligence.attack_collector",
        "report": "attack_report.json",
        "delay_after": 0,
    },
]

# Run these stages in order after all intelligence collectors succeed.
PIPELINE = [
    {
        "name": "Software Inventory",
        "module": "monitoring.software_inventory",
        "report": "software_inventory.json",
    },
    {
        "name": "Software Vulnerability Matching",
        "module": "security.vulnerability_matcher",
        "report": "vulnerability_candidates.json",
    },
    {
        "name": "CVE Enrichment",
        "module": "intelligence.cve_enricher",
        "report": "nvd_enrichment.json",
    },
    {
        "name": "Risk Assessment",
        "module": "security.risk_engine",
        "report": "risk_report.json",
    },
]


def validate_report(report_path):
    """Check that a report exists and contains valid JSON."""
    if not report_path.exists():
        return False, "Report file was not created."

    try:
        with report_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, (dict, list)):
            return False, "Report JSON has an unexpected structure."

        return True, "Report validated successfully."

    except (json.JSONDecodeError, OSError) as error:
        return False, f"Report validation failed: {error}"


def run_module(stage, timeout=180):
    """Execute one project module and validate its output report."""
    report_path = REPORTS_DIR / stage["report"]

    print(f"\n[RUNNING] {stage['name']}")

    try:
        result = subprocess.run(
            [sys.executable, "-m", stage["module"]],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        if result.stdout:
            print(result.stdout.strip())

        if result.returncode != 0:
            print(f"[FAILED] {stage['name']}")
            if result.stderr:
                print(result.stderr.strip())

            return {
                "name": stage["name"],
                "module": stage["module"],
                "status": "FAILED",
                "message": f"Process exited with code {result.returncode}.",
            }

        valid, message = validate_report(report_path)

        if not valid:
            print(f"[FAILED] {stage['name']}: {message}")

            return {
                "name": stage["name"],
                "module": stage["module"],
                "status": "FAILED",
                "message": message,
            }

        print(f"[SUCCESS] {stage['name']}: {message}")

        return {
            "name": stage["name"],
            "module": stage["module"],
            "status": "SUCCESS",
            "message": message,
        }

    except subprocess.TimeoutExpired:
        print(f"[FAILED] {stage['name']}: timed out.")

        return {
            "name": stage["name"],
            "module": stage["module"],
            "status": "FAILED",
            "message": f"Execution exceeded {timeout} seconds.",
        }

    except Exception as error:
        print(f"[ERROR] {stage['name']}: {error}")

        return {
            "name": stage["name"],
            "module": stage["module"],
            "status": "FAILED",
            "message": str(error),
        }


def run_collectors():
    """Run all intelligence collectors."""
    results = []

    for collector in COLLECTORS:
        result = run_module(collector)
        results.append(result)

        if result["status"] != "SUCCESS":
            print("\n[STOPPED] Intelligence collection failed.")
            break

        delay = collector.get("delay_after", 0)

        if delay:
            print(f"\nWaiting {delay} seconds before the next API request...")
            time.sleep(delay)

    return results


def run_pipeline():
    """Run inventory and vulnerability assessment stages in order."""
    results = []

    for stage in PIPELINE:
        result = run_module(stage)
        results.append(result)

        if result["status"] != "SUCCESS":
            print(
                "\n[STOPPED] Assessment pipeline halted "
                "to avoid processing incomplete or stale data."
            )

            # Record remaining stages as skipped.
            completed = len(results)

            for remaining in PIPELINE[completed:]:
                results.append({
                    "name": remaining["name"],
                    "module": remaining["module"],
                    "status": "SKIPPED",
                    "message": "An earlier pipeline stage failed.",
                })

            break

    return results


def save_status(collector_results, pipeline_results):
    """Save an overall update summary."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    collector_success = sum(
        item["status"] == "SUCCESS" for item in collector_results
    )

    pipeline_success = sum(
        item["status"] == "SUCCESS" for item in pipeline_results
    )

    collector_failed = any(
        item["status"] != "SUCCESS" for item in collector_results
    )

    pipeline_failed = any(
        item["status"] == "FAILED" for item in pipeline_results
    )

    if collector_failed:
        overall_status = "INTELLIGENCE_UPDATE_FAILED"
    elif pipeline_failed:
        overall_status = "ASSESSMENT_PIPELINE_FAILED"
    else:
        overall_status = "SUCCESS"

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "overall_status": overall_status,
        "collectors": {
            "successful": collector_success,
            "total": len(COLLECTORS),
            "results": collector_results,
        },
        "pipeline": {
            "successful": pipeline_success,
            "total": len(PIPELINE),
            "results": pipeline_results,
        },
    }

    status_path = REPORTS_DIR / "intelligence_update_status.json"

    with status_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print(f"\nUpdate status saved to: {status_path}")

    return summary


def update_all():
    """Run the complete intelligence and assessment update."""
    print("=" * 60)
    print("EAGLEWATCH AI - AUTOMATED SECURITY UPDATE")
    print("=" * 60)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    collector_results = run_collectors()

    all_collectors_succeeded = (
        len(collector_results) == len(COLLECTORS)
        and all(
            item["status"] == "SUCCESS"
            for item in collector_results
        )
    )

    if all_collectors_succeeded:
        print("\nAll intelligence collectors succeeded.")
        print("\nStarting the assessment pipeline...")

        pipeline_results = run_pipeline()

    else:
        print("\n[SKIPPED] Assessment pipeline not started.")
        print("Intelligence collection was incomplete.")

        pipeline_results = [
            {
                "name": stage["name"],
                "module": stage["module"],
                "status": "SKIPPED",
                "message": "Intelligence collection did not fully succeed.",
            }
            for stage in PIPELINE
        ]

    summary = save_status(collector_results, pipeline_results)

    print("\n" + "=" * 60)
    print("UPDATE SUMMARY")
    print("=" * 60)

    print(
        f"Intelligence collectors: "
        f"{summary['collectors']['successful']}/"
        f"{summary['collectors']['total']} successful"
    )

    print(
        f"Assessment pipeline: "
        f"{summary['pipeline']['successful']}/"
        f"{summary['pipeline']['total']} successful"
    )

    print(f"Overall status: {summary['overall_status']}")
    print("=" * 60)

    return summary


if __name__ == "__main__":
    update_all()
