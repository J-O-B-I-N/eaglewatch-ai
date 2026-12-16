"""Record a validated manual assessment without claiming a full update."""

import json
from datetime import datetime, timedelta, timezone

from intelligence import auto_update
from security.assessment_status import (
    MANUAL_ASSESSMENT_MAX_AGE,
    parse_aware_timestamp,
)


def create_manual_assessment_status(report_dir=None):
    """Validate the assessment artifacts and write a distinct manual record."""
    report_dir = report_dir or auto_update.REPORTS_DIR
    validated_modules = []
    validated_reports = []
    risk_data = None
    assessment_time = datetime.now(timezone.utc)

    for stage in auto_update.PIPELINE:
        valid, message, data = auto_update.validate_report(
            report_dir / stage["report"], stage
        )
        if not valid:
            raise ValueError(
                f"Cannot record manual assessment: {stage['module']}: {message}"
            )
        validated_modules.append(stage["module"])
        validated_reports.append((stage, data))
        if stage["module"] == "security.risk_engine":
            risk_data = data

    if risk_data is None:
        raise ValueError("Risk assessment report was not validated.")

    risk_time = parse_aware_timestamp(risk_data.get("generated_at"))
    if risk_time is None:
        raise ValueError(
            "Cannot record manual assessment: risk report generated_at "
            "must be a timezone-aware ISO timestamp."
        )

    for stage, data in validated_reports:
        schema = auto_update.REPORT_SCHEMAS[stage["module"]]
        for field in schema.get("timestamps", ()):
            timestamp = parse_aware_timestamp(data.get(field))
            if timestamp is None:
                raise ValueError(
                    f"Cannot record manual assessment: {stage['module']} "
                    f"report field '{field}' must be a timezone-aware ISO timestamp."
                )
            age = assessment_time - timestamp
            if age < timedelta(0):
                raise ValueError(
                    f"Cannot record manual assessment: {stage['module']} "
                    f"report field '{field}' is in the future."
                )
            if age > MANUAL_ASSESSMENT_MAX_AGE:
                raise ValueError(
                    f"Cannot record manual assessment: {stage['module']} "
                    f"report field '{field}' is outside the freshness window."
                )
            if timestamp > risk_time:
                raise ValueError(
                    f"Cannot record manual assessment: {stage['module']} "
                    f"report field '{field}' is later than the risk report."
                )

    summary = {
        "assessment_type": "MANUAL_ASSESSMENT",
        "status": "SUCCESS",
        "timestamp_utc": assessment_time.isoformat(),
        "risk_report_generated_at": risk_data["generated_at"],
        "total_assessments": risk_data["total_assessments"],
        "confirmed_vulnerabilities": risk_data["confirmed_vulnerabilities"],
        "validated_modules": validated_modules,
        "note": (
            "Assessment artifacts were validated for a manual run. "
            "This record does not indicate that intelligence collectors or "
            "the full automatic update completed."
        ),
    }

    status_path = report_dir / "manual_assessment_status.json"
    with status_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)
        file.write("\n")
    return summary


if __name__ == "__main__":
    status = create_manual_assessment_status()
    print("Manual assessment status saved.")
    print("Validated modules:", len(status["validated_modules"]))
