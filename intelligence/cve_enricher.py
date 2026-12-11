
import json
import requests
from pathlib import Path
from datetime import datetime, timezone

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REPORT_DIR = Path("reports")

def load_candidates():
    path = REPORT_DIR / "vulnerability_candidates.json"

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)

def extract_cpe_matches(data):
    matches = []

    def walk(obj):
        if isinstance(obj, dict):
            for match in obj.get("cpeMatch", []):
                matches.append({
                    "criteria": match.get("criteria"),
                    "vulnerable": match.get("vulnerable"),
                    "version_start_including": match.get(
                        "versionStartIncluding"
                    ),
                    "version_start_excluding": match.get(
                        "versionStartExcluding"
                    ),
                    "version_end_including": match.get(
                        "versionEndIncluding"
                    ),
                    "version_end_excluding": match.get(
                        "versionEndExcluding"
                    )
                })

            for key, value in obj.items():
                if key != "cpeMatch":
                    walk(value)

        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    return matches

def fetch_nvd_details(cve_ids):
    if not cve_ids:
        return None

    print("Requesting NVD details for", len(cve_ids), "CVEs...")

    try:
        response = requests.get(
            NVD_API,
            params={"cveIds": ",".join(cve_ids)},
            headers={"User-Agent": "EagleWatch-AI/1.0"},
            timeout=60
        )

        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        print("NVD connection error:", error)
        return None

    except ValueError as error:
        print("Invalid NVD response:", error)
        return None

def main():
    print("\n===== EagleWatch AI CVE Enrichment =====")

    try:
        candidate_data = load_candidates()
    except (OSError, json.JSONDecodeError) as error:
        print("Could not load candidate report:", error)
        return

    candidates = candidate_data.get("candidates", [])

    cve_ids = sorted({
        item["cve_id"]
        for item in candidates
        if item.get("cve_id")
    })

    data = fetch_nvd_details(cve_ids)

    if data is None:
        print("Enrichment could not be completed.")
        return

    enriched = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")

        matches = extract_cpe_matches(
            cve.get("configurations", [])
        )

        enriched.append({
            "cve_id": cve_id,
            "description": next(
                (
                    desc.get("value")
                    for desc in cve.get("descriptions", [])
                    if desc.get("lang") == "en"
                ),
                "No English description available."
            ),
            "published": cve.get("published"),
            "cpe_matches": matches,
            "has_affected_product_data": len(matches) > 0
        })

    report = {
        "tool": "EagleWatch AI",
        "source": "NIST NVD CVE API",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "requested_cves": len(cve_ids),
        "retrieved_cves": len(enriched),
        "records_with_cpe_data": sum(
            item["has_affected_product_data"]
            for item in enriched
        ),
        "vulnerabilities": enriched
    }

    output_path = REPORT_DIR / "nvd_enrichment.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("CVEs requested:", len(cve_ids))
    print("CVEs retrieved:", len(enriched))
    print(
        "Records with affected-product data:",
        report["records_with_cpe_data"]
    )
    print("Report saved to:", output_path)

if __name__ == "__main__":
    main()
