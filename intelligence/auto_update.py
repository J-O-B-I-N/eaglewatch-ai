
import subprocess
import sys
import json
import time

from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"

COLLECTORS = [
    {
        "name": "NVD",
        "module": "intelligence.nvd_collector",
        "report": "nvd_report.json"
    },
    {
        "name": "CISA KEV",
        "module": "intelligence.kev_collector",
        "report": "kev_report.json"
    },
    {
        "name": "MITRE ATT&CK",
        "module": "intelligence.attack_collector",
        "report": "attack_report.json"
    }
]


def run_collector(collector):
    name = collector["name"]
    report_path = REPORT_DIR / collector["report"]

    print(f"\nStarting {name} update...")

    # Record existing report timestamp and size.
    old_state = None

    if report_path.exists():
        stat = report_path.stat()
        old_state = (stat.st_mtime_ns, stat.st_size)

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                collector["module"]
            ],
            cwd=PROJECT_DIR,
            capture_output=True,
            text=True,
            timeout=180
        )

        if result.stdout:
            print(result.stdout)

        if result.returncode != 0:
            print(f"{name} update FAILED.")
            if result.stderr:
                print(result.stderr)

            return "FAILED"

        if not report_path.exists():
            print(f"{name}: report was not created.")
            return "FAILED"

        # Check that the generated report is valid JSON.
        with report_path.open("r", encoding="utf-8") as file:
            report = json.load(file)

        if not isinstance(report, dict):
            print(f"{name}: unexpected report format.")
            return "FAILED"

        # Confirm the report was actually updated.
        stat = report_path.stat()
        new_state = (stat.st_mtime_ns, stat.st_size)

        if old_state is not None and new_state == old_state:
            print(f"{name}: report was not refreshed.")
            return "FAILED"

        print(f"{name} update SUCCESSFUL.")
        return "SUCCESS"

    except subprocess.TimeoutExpired:
        print(f"{name} update timed out.")
        return "FAILED"

    except (OSError, json.JSONDecodeError) as error:
        print(f"{name} update error: {error}")
        return "FAILED"


def update_all():
    REPORT_DIR.mkdir(exist_ok=True)

    print("\n====================================")
    print("       EAGLEWATCH AI INTELLIGENCE")
    print("====================================")
    print("Update started:", datetime.now(timezone.utc).isoformat())

    results = {}

    for collector in COLLECTORS:
        results[collector["name"]] = run_collector(collector)

        # Respect NVD's unauthenticated API rate limit.
        if collector["name"] == "NVD":
            print("Waiting 35 seconds for API rate-limit safety...")
            time.sleep(35)

    successful = sum(
        status == "SUCCESS"
        for status in results.values()
    )

    summary = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "successful_updates": successful,
        "total_sources": len(results),
        "results": results
    }

    status_path = REPORT_DIR / "intelligence_update_status.json"

    with status_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n========== UPDATE SUMMARY ==========")

    for name, status in results.items():
        print(f"{name}: {status}")

    print(f"\nSuccessful sources: {successful}/{len(results)}")
    print("Status saved to:", status_path)


if __name__ == "__main__":
    update_all()
