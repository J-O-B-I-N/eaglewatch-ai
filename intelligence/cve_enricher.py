
import json
import time
import requests

from pathlib import Path
from datetime import datetime, timezone


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REPORT_DIR = Path("reports")
BATCH_SIZE = 20


def load_candidates():
    path = REPORT_DIR / "vulnerability_candidates.json"

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def extract_cpe_matches(data):
    """Extract CPE matches while retaining their original fields."""
    matches = []

    def walk(obj):
        if isinstance(obj, dict):
            for match in obj.get("cpeMatch", []):
                matches.append(dict(match))

            for key, value in obj.items():
                if key != "cpeMatch":
                    walk(value)

        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    return matches


def extract_cvss(cve):
    """Collect available CVSS metrics without choosing between versions."""
    results = {}

    metrics = cve.get("metrics", {})

    for metric_name, entries in metrics.items():
        results[metric_name] = []

        for entry in entries:
            results[metric_name].append({
                "source": entry.get("source"),
                "type": entry.get("type"),
                "cvss_data": entry.get("cvssData", {}),
                "exploitability_score": entry.get(
                    "exploitabilityScore"
                ),
                "impact_score": entry.get("impactScore")
            })

    return results


def extract_weaknesses(cve):
    weaknesses = []

    for item in cve.get("weaknesses", []):
        for description in item.get("description", []):
            weaknesses.append({
                "source": item.get("source"),
                "type": item.get("type"),
                "language": description.get("lang"),
                "value": description.get("value")
            })

    return weaknesses


def extract_references(cve):
    references = []

    for item in cve.get("references", []):
        references.append({
            "url": item.get("url"),
            "source": item.get("source"),
            "tags": item.get("tags", [])
        })

    return references


def fetch_nvd_batch(session, cve_ids):
    if not cve_ids:
        return []

    print("Requesting NVD details for", len(cve_ids), "CVEs...")

    try:
        response = session.get(
            NVD_API,
            params={"cveIds": ",".join(cve_ids)},
            timeout=60
        )

        response.raise_for_status()
        data = response.json()

        return data.get("vulnerabilities", [])

    except requests.RequestException as error:
        print("NVD connection error:", error)
        return None

    except ValueError as error:
        print("Invalid NVD response:", error)
        return None


def fetch_nvd_details(cve_ids):
    if not cve_ids:
        return []

    retrieved = []

    with requests.Session() as session:
        session.headers.update({
            "User-Agent": "EagleWatch-AI/1.0"
        })

        batches = [
            cve_ids[index:index + BATCH_SIZE]
            for index in range(0, len(cve_ids), BATCH_SIZE)
        ]

        for index, batch in enumerate(batches):
            results = fetch_nvd_batch(session, batch)

            if results is None:
                print("A batch failed. Enrichment stopped.")
                return None

            retrieved.extend(results)

            if index < len(batches) - 1:
                time.sleep(35)

    return retrieved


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

    if not cve_ids:
        print("No CVE identifiers found.")
        return

    vulnerabilities = fetch_nvd_details(cve_ids)

    if vulnerabilities is None:
        print("Enrichment could not be completed.")
        return

    enriched = []

    for item in vulnerabilities:
        cve = item.get("cve", {})
        cve_id = cve.get("id")

        configurations = cve.get("configurations", [])

        cpe_matches = extract_cpe_matches(configurations)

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
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"),
            "configurations": configurations,
            "cpe_matches": cpe_matches,
            "cvss": extract_cvss(cve),
            "weaknesses": extract_weaknesses(cve),
            "references": extract_references(cve),
            "has_affected_product_data": len(cpe_matches) > 0
        })

    retrieved_ids = {
        item["cve"].get("id")
        for item in vulnerabilities
        if item.get("cve", {}).get("id")
    }

    missing_cves = sorted(set(cve_ids) - retrieved_ids)

    report = {
        "tool": "EagleWatch AI",
        "source": "NIST NVD CVE API",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "requested_cves": len(cve_ids),
        "retrieved_cves": len(enriched),
        "missing_cves": missing_cves,
        "records_with_cpe_data": sum(
            item["has_affected_product_data"]
            for item in enriched
        ),
        "vulnerabilities": enriched
    }

    REPORT_DIR.mkdir(exist_ok=True)

    output_path = REPORT_DIR / "nvd_enrichment.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("CVEs requested:", len(cve_ids))
    print("CVEs retrieved:", len(enriched))
    print("CVEs missing:", len(missing_cves))
    print(
        "Records with affected-product data:",
        report["records_with_cpe_data"]
    )
    print("Report saved to:", output_path)


if __name__ == "__main__":
    main()
