
import requests
import json
from pathlib import Path
from datetime import datetime, timezone, timedelta

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_recent_cves():
    print("\n===== EagleWatch AI =====")
    print("Connecting to NVD threat intelligence...")

    now = datetime.now(timezone.utc)
    start_date = now - timedelta(days=30)

    params = {
        "resultsPerPage": 20,
        "pubStartDate": start_date.isoformat(timespec="milliseconds"),
        "pubEndDate": now.isoformat(timespec="milliseconds")
    }

    headers = {
        "User-Agent": "EagleWatch-AI/1.0"
    }

    try:
        response = requests.get(
            NVD_API,
            params=params,
            headers=headers,
            timeout=30
        )

        response.raise_for_status()
        data = response.json()

        vulnerabilities = data.get("vulnerabilities", [])
        results = []

        for item in vulnerabilities:
            cve = item.get("cve", {})

            descriptions = cve.get("descriptions", [])

            description = next(
                (
                    d["value"]
                    for d in descriptions
                    if d.get("lang") == "en"
                ),
                "No English description available."
            )

            metrics = cve.get("metrics", {})

            cvss_score = None
            cvss_version = None
            severity = "UNKNOWN"

            metric_types = (
                ("cvssMetricV40", "4.0"),
                ("cvssMetricV31", "3.1"),
                ("cvssMetricV30", "3.0"),
                ("cvssMetricV2", "2.0")
            )

            for metric_type, version in metric_types:
                metric_list = metrics.get(metric_type, [])

                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})

                    cvss_score = cvss_data.get("baseScore")
                    cvss_version = version

                    severity = (
                        cvss_data.get("baseSeverity")
                        or metric_list[0].get("baseSeverity")
                        or "UNKNOWN"
                    )

                    break

            results.append({
                "cve_id": cve.get("id"),
                "description": description,
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "cvss_score": cvss_score,
                "cvss_version": cvss_version,
                "severity": severity
            })

        results.sort(
            key=lambda item: item.get("published") or "",
            reverse=True
        )

        return results

    except requests.RequestException as error:
        print("NVD connection error:", error)
        return None

    except ValueError as error:
        print("Could not decode NVD response:", error)
        return None


def save_cves(cves):
    if cves is None:
        return

    Path("reports").mkdir(exist_ok=True)

    report = {
        "tool": "EagleWatch AI",
        "source": "NIST National Vulnerability Database",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_cves": len(cves),
        "vulnerabilities": cves
    }

    report_path = Path("reports/nvd_report.json")

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nVulnerabilities collected:", len(cves))
    print("Report saved to:", report_path)


if __name__ == "__main__":
    vulnerabilities = fetch_recent_cves()

    if vulnerabilities is not None:
        save_cves(vulnerabilities)

        print("\nRecent vulnerability information:")

        for item in vulnerabilities:
            print(
                item["cve_id"],
                "| Severity:", item["severity"],
                "| CVSS:", item["cvss_score"],
                "| CVSS Version:", item["cvss_version"]
            )
