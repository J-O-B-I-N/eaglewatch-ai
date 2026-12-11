
import requests
import json
from pathlib import Path
from datetime import datetime, timezone

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_kev():
    print("\n===== EagleWatch AI =====")
    print("Connecting to CISA KEV catalog...")

    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()

        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])

        print("CISA records collected:", len(vulnerabilities))

        return vulnerabilities

    except requests.RequestException as error:
        print("CISA connection error:", error)
        return None

    except ValueError as error:
        print("Could not decode CISA response:", error)
        return None


def save_kev(vulnerabilities):
    if vulnerabilities is None:
        return

    Path("reports").mkdir(exist_ok=True)

    report = {
        "tool": "EagleWatch AI",
        "source": "CISA Known Exploited Vulnerabilities Catalog",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities
    }

    report_path = Path("reports/kev_report.json")

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("KEV report saved to:", report_path)


if __name__ == "__main__":
    vulnerabilities = fetch_kev()

    if vulnerabilities is not None:
        save_kev(vulnerabilities)

        print("\nFirst 10 known exploited vulnerabilities:")

        for item in vulnerabilities[:10]:
            print(
                item.get("cveID"),
                "| Vendor:", item.get("vendorProject"),
                "| Product:", item.get("product"),
                "| Date added:", item.get("dateAdded")
            )
