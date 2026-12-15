
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

INPUT_PATH = Path("reports/changelog_evidence.json")
OUTPUT_PATH = Path("reports/validated_evidence.json")


def validate_record(record):
    status = record.get("evidence_status")
    version_relation = record.get("version_relation")
    evidence_text = record.get("evidence_text", "").lower()

    result = {
        "package": record.get("package"),
        "source_package": record.get("source_package"),
        "installed_version": record.get("installed_version"),
        "cve_id": record.get("cve_id"),
        "changelog_version": record.get("changelog_version"),
        "distribution": record.get("distribution"),
        "evidence_status": status,
        "version_relation": version_relation,
        "verification_status": "UNVERIFIED",
        "confirmed_vulnerable": False
    }

    if status == "CHANGELOG_NOT_FOUND":
        result["evidence_strength"] = "NO_CHANGELOG_EVIDENCE"

    elif status == "NO_CHANGELOG_EVIDENCE":
        result["evidence_strength"] = "NO_CHANGELOG_EVIDENCE"

    elif status == "FIX_EXPLICITLY_STATED":
        if version_relation == "INSTALLED_VERSION_NEWER_OR_EQUAL":
            result["evidence_strength"] = "STRONG_CHANGELOG_EVIDENCE"
        else:
            result["evidence_strength"] = "VERSION_RELATION_UNKNOWN"

    elif status == "CVE_LISTED_IN_SECURITY_RELEASE":
        if version_relation == "INSTALLED_VERSION_NEWER_OR_EQUAL":
            result["evidence_strength"] = "SUPPORTING_CHANGELOG_EVIDENCE"
        else:
            result["evidence_strength"] = "VERSION_RELATION_UNKNOWN"

    elif status == "CVE_MENTIONED_OTHER_CONTEXT":
        result["evidence_strength"] = "WEAK_CHANGELOG_EVIDENCE"

    else:
        result["evidence_strength"] = "INSUFFICIENT_EVIDENCE"

    # Preserve distribution context; it matters when interpreting
    # package evidence from a different distribution.
    if result["distribution"] not in (None, "kali", "kali-rolling"):
        result["distribution_context"] = "NON_KALI_CHANGELOG"
    else:
        result["distribution_context"] = "KALI_OR_UNSPECIFIED"

    result["explicit_fix_wording"] = (
        status == "FIX_EXPLICITLY_STATED"
    )

    result["evidence_excerpt"] = (
        record.get("evidence_text", "")[:2500]
    )

    return result


def main():
    if not INPUT_PATH.is_file():
        print("Input report not found:", INPUT_PATH)
        return

    with INPUT_PATH.open(encoding="utf-8") as file:
        report = json.load(file)

    records = report.get("results", [])

    validated = [
        validate_record(record)
        for record in records
    ]

    counts = Counter(
        item["evidence_strength"]
        for item in validated
    )

    output = {
        "tool": "EagleWatch Evidence Validator",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_records": len(validated),
        "verification_policy": (
            "Evidence strength is not a vulnerability or remediation verdict."
        ),
        "evidence_strength_counts": dict(counts),
        "results": validated
    }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        json.dumps(output, indent=4),
        encoding="utf-8"
    )

    print("===== EagleWatch Evidence Validator =====")
    print("Records validated:", len(validated))

    for status, count in sorted(counts.items()):
        print(f"{status}: {count}")

    print("\nReport saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
