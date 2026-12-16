"""Shared validation for independently recorded manual assessments."""

from datetime import datetime, timedelta, timezone


REQUIRED_MANUAL_MODULES = frozenset({
    "monitoring.software_inventory",
    "security.vulnerability_matcher",
    "intelligence.cve_enricher",
    "security.kali_package_checker",
    "security.changelog_checker",
    "security.evidence_validator",
    "security.risk_engine",
})
MANUAL_ASSESSMENT_MAX_AGE = timedelta(hours=26)


def parse_aware_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def is_current_manual_assessment(
    manual, risk, now, max_age=MANUAL_ASSESSMENT_MAX_AGE
):
    """Validate a manual record against the exact risk report it describes."""
    if not isinstance(manual, dict) or not isinstance(risk, dict):
        return False
    assessments = risk.get("assessments")
    modules = manual.get("validated_modules")
    if not isinstance(assessments, list) or not isinstance(modules, list):
        return False
    if not all(isinstance(module, str) for module in modules):
        return False
    if manual.get("assessment_type") != "MANUAL_ASSESSMENT":
        return False
    if manual.get("status") != "SUCCESS":
        return False
    if not REQUIRED_MANUAL_MODULES.issubset(set(modules)):
        return False

    now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now
    now = now.astimezone(timezone.utc)
    manual_time = parse_aware_timestamp(manual.get("timestamp_utc"))
    report_time = parse_aware_timestamp(risk.get("generated_at"))
    recorded_report_time = parse_aware_timestamp(
        manual.get("risk_report_generated_at")
    )

    def fresh(timestamp):
        if timestamp is None:
            return False
        age = now - timestamp
        return timedelta(0) <= age <= max_age

    if not fresh(manual_time) or not fresh(report_time):
        return False
    if report_time != recorded_report_time or report_time > manual_time:
        return False

    confirmed = sum(
        1 for item in assessments
        if isinstance(item, dict) and item.get("confirmed_vulnerable") is True
    )
    total = len(assessments)
    return (
        manual.get("total_assessments") == total
        and risk.get("total_assessments") == total
        and manual.get("confirmed_vulnerabilities") == confirmed
        and risk.get("confirmed_vulnerabilities") == confirmed
    )
