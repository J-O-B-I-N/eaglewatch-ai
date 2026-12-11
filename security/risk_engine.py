
import json
from pathlib import Path
from datetime import datetime, timezone

from security.version_checker import is_version_affected


REPORT_DIR = Path("reports")


def load_json(filename):
    path = REPORT_DIR / filename

    if not path.exists():
        print("Missing report:", filename)
        return None

    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        print("Could not read", filename, ":", error)
        return None


def normalize(value):
    return (value or "").lower().replace("_", "-").strip()


def assess_candidate(candidate, enrichment, package_evidence):
    cve_id = candidate.get("cve_id")
    package_name = candidate.get("package")
    installed_version = candidate.get("installed_version")

    result = {
        "package": package_name,
        "installed_version": installed_version,
        "cve_id": cve_id,
        "vendor": candidate.get("vendor"),
        "product": candidate.get("product"),
        "kev_listed": True,
        "investigation_priority": "HIGH",
        "nvd_version_assessment": "UNKNOWN",
        "product_identity": "UNVERIFIED",
        "distribution_patch_status": "UNKNOWN",
        "confirmed_vulnerable": False
    }

    package_info = package_evidence.get(package_name, {})

    result["apt_update_status"] = package_info.get(
        "update_status", "UNKNOWN"
    )

    cve_record = enrichment.get(cve_id)

    if not cve_record:
        result["reason"] = "NVD enrichment record unavailable."
        return result

    cpe_matches = cve_record.get("cpe_matches", [])

    # Require an exact package/product name match.
    # Do not automatically equate Chrome with Chromium.
    matching_cpes = []

    for cpe in cpe_matches:
        parts = cpe.get("criteria", "").split(":")

        if len(parts) >= 6:
            cpe_product = normalize(parts[4])

            if cpe_product == normalize(package_name):
                matching_cpes.append(cpe)

    if not matching_cpes:
        result["nvd_version_assessment"] = "NOT_EVALUATED"
        result["reason"] = (
            "NVD product identity does not exactly match "
            "the installed package name."
        )
        return result

    result["product_identity"] = "PACKAGE_NAME_MATCH"

    evaluations = []

    for cpe in matching_cpes:
        try:
            evaluation = is_version_affected(
                installed_version,
                cpe
            )
            evaluations.append(evaluation)
        except (ValueError, RuntimeError) as error:
            print("Version evaluation error:", error)

    if any(value is True for value in evaluations):
        result["nvd_version_assessment"] = "VERSION_RANGE_MATCH"
        result["reason"] = (
            "Installed version falls within an NVD affected range. "
            "Distribution patch status still requires verification."
        )

    elif evaluations and all(value is False for value in evaluations):
        result["nvd_version_assessment"] = "OUTSIDE_LISTED_RANGES"
        result["reason"] = (
            "Installed version is outside the evaluated NVD ranges."
        )

    else:
        result["nvd_version_assessment"] = "UNKNOWN"
        result["reason"] = "Insufficient NVD version boundary information."

    return result


def main():
    print("\n===== EagleWatch AI Integrated Risk Engine =====")

    candidates_data = load_json("vulnerability_candidates.json")
    enrichment_data = load_json("nvd_enrichment.json")
    kali_data = load_json("kali_package_report.json")

    if not candidates_data or not enrichment_data or not kali_data:
        print("Required reports are missing. Cannot continue.")
        return

    enrichment = {
        item["cve_id"]: item
        for item in enrichment_data.get("vulnerabilities", [])
    }

    package_evidence = {
        item["package"]: item
        for item in kali_data.get("packages", [])
    }

    assessments = []

    for candidate in candidates_data.get("candidates", []):
        assessment = assess_candidate(
            candidate,
            enrichment,
            package_evidence
        )
        assessments.append(assessment)

    report = {
        "tool": "EagleWatch AI",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_assessments": len(assessments),
        "confirmed_vulnerabilities": sum(
            item["confirmed_vulnerable"] for item in assessments
        ),
        "note": (
            "Investigation priorities and NVD version comparisons "
            "are not proof of vulnerability. Distribution-specific "
            "patch verification is required."
        ),
        "assessments": assessments
    }

    output_path = REPORT_DIR / "risk_report.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("Candidates assessed:", len(assessments))
    print("Confirmed vulnerabilities:", report["confirmed_vulnerabilities"])
    print("Risk report saved:", output_path)

    print("\nFirst 10 assessments:")

    for item in assessments[:10]:
        print(
            item["package"],
            "|", item["cve_id"],
            "| Version:", item["nvd_version_assessment"],
            "| Product:", item["product_identity"],
            "| APT:", item["apt_update_status"]
        )


if __name__ == "__main__":
    main()
