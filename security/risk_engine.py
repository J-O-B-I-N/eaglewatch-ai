import json
import os
from pathlib import Path
from datetime import datetime, timezone
import uuid

from security.version_checker import is_version_affected


REPORT_DIR = Path("reports")

# Prototype vulnerability statuses
STATUS_VULNERABLE = "VULNERABLE"
STATUS_POTENTIALLY_VULNERABLE = "POTENTIALLY VULNERABLE"
STATUS_NO_KNOWN_VULNERABILITY = "NO KNOWN VULNERABILITY DETECTED"
STATUS_INVESTIGATION_REQUIRED = "INVESTIGATION REQUIRED"
STATUS_LIKELY_SAFE = "LIKELY SAFE"  # No evidence of vulnerability on rolling-release distro
STATUS_DATA_UNAVAILABLE = "DATA UNAVAILABLE"

CPE_PRODUCT_MAPPINGS = {
    "openssl": {("openssl", "openssl")},
    "samba": {("samba", "samba")},
    "php": {("php", "php")},
    "sudo": {("sudo_project", "sudo")},
    "git": {("git-scm", "git")},
    "ghostscript": {("artifex", "ghostscript")},
    "imagemagick": {("imagemagick", "imagemagick")},
    "inetutils": {("gnu", "inetutils")},
    "freetype": {("freetype", "freetype")},
    "brotli": {
        ("google", "brotli"),
    },
    "starlette": {("encode", "starlette")},
    "unrar-nonfree": {("rarlab", "unrar")},
    "virtualbox": {("oracle", "virtualbox")},
    "openssh": {("openbsd", "openssh")},
}

RELATED_PRODUCT_CANDIDATES = {
    "chromium": {("google", "chrome")},
}


def load_debian_tracker_report():
    """Load the Debian Security Tracker report.

    Returns a dict with 'status' and 'data' keys:
    - status: 'available', 'unavailable', or 'error'
    - data: the report dict if available, None otherwise
    """
    report_path = REPORT_DIR / "debian_security_report.json"

    if not report_path.is_file():
        return {"status": "unavailable", "data": None}

    try:
        with report_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        # Validate basic structure
        if not isinstance(data, dict) or "findings" not in data:
            return {"status": "error", "data": None}

        return {"status": "available", "data": data}
    except (OSError, json.JSONDecodeError):
        return {"status": "error", "data": None}


def build_tracker_index(tracker_data):
    """Build an index of tracker findings by (source_package, cve_id).

    Returns a dict mapping (source_package, cve_id) to a list of findings
    (multiple binaries from same source may have separate findings).
    """
    index = {}

    if not tracker_data or not isinstance(tracker_data.get("findings"), list):
        return index

    for finding in tracker_data["findings"]:
        if not isinstance(finding, dict):
            continue

        key = (
            finding.get("source_package", "").lower(),
            finding.get("cve_id", "").upper(),
        )

        if key[0] and key[1]:
            if key not in index:
                index[key] = []
            index[key].append(finding)

    return index


def build_kev_index(kev_data):
    """Build an index of KEV entries by CVE ID for prioritization.

    Returns a dict mapping CVE ID to KEV entry data.
    """
    index = {}

    if not kev_data or not isinstance(kev_data.get("vulnerabilities"), list):
        return index

    for entry in kev_data["vulnerabilities"]:
        if not isinstance(entry, dict):
            continue

        cve_id = entry.get("cveID", "").upper()
        if cve_id:
            index[cve_id] = {
                "vendor": entry.get("vendorProject"),
                "product": entry.get("product"),
                "name": entry.get("vulnerabilityName"),
                "date_added": entry.get("dateAdded"),
                "due_date": entry.get("dueDate"),
                "ransomware_use": entry.get("knownRansomwareCampaignUse"),
                "forensic_triage": entry.get("forensicTriage"),
            }

    return index


def get_tracker_evidence(candidate, tracker_index):
    """Get Debian Security Tracker evidence for a candidate.

    Returns a dict with tracker matching information.

    Important: The tracker only contains findings for binary packages where
    the installed version is OLDER than the fixed version. If a binary
    package's version is >= fixed, it won't be in the findings at all.

    This function matches by binary package name (not just source package)
    to avoid incorrectly marking fixed binaries as vulnerable when other
    binaries from the same source are still vulnerable.
    """
    source_package = candidate.get("source_package", "").lower()
    cve_id = candidate.get("cve_id", "").upper()
    # Get the binary package name from the candidate
    binary_package = candidate.get("package", "").lower()

    key = (source_package, cve_id)
    findings = tracker_index.get(key, [])

    if not findings:
        return {
            "tracker_match": False,
            "tracker_findings": [],
            "tracker_assessment": None,
            "tracker_status": None,
            "tracker_urgency": None,
            "tracker_fixed_version": None,
            "tracker_matched_release": None,
            "tracker_release_exact": None,
        }

    # Find the specific finding for this binary package.
    # The tracker findings are per-binary, and a binary not in the findings
    # means its version is >= fixed (i.e., not vulnerable).
    matching_finding = None
    for finding in findings:
        finding_binary = finding.get("binary_package", "").lower()
        if finding_binary == binary_package:
            matching_finding = finding
            break

    # No finding for this specific binary means it's fixed (version >= fixed)
    if not matching_finding:
        return {
            "tracker_match": False,
            "tracker_findings": [],
            "tracker_assessment": None,
            "tracker_status": None,
            "tracker_urgency": None,
            "tracker_fixed_version": None,
            "tracker_matched_release": None,
            "tracker_release_exact": None,
        }

    return {
        "tracker_match": True,
        "tracker_findings": [matching_finding],
        "tracker_assessment": matching_finding.get("assessment"),
        "tracker_status": matching_finding.get("tracker_status"),
        "tracker_urgency": matching_finding.get("urgency"),
        "tracker_fixed_version": matching_finding.get("fixed_version"),
        "tracker_matched_release": matching_finding.get("matched_release"),
        "tracker_release_exact": matching_finding.get("release_match_exact", False),
    }


def determine_vulnerability_status(
    tracker_evidence,
    nvd_assessment,
    changelog_strength,
    tracker_available,
    apt_update_status=None,
):
    """Determine the final vulnerability status based on all evidence.

    Uses the agreed prototype statuses:
    - VULNERABLE: tracker confirms installed version < fixed version
    - POTENTIALLY VULNERABLE: tracker uncertain, or fallback release match
    - NO KNOWN VULNERABILITY DETECTED: no matching evidence of vulnerability
    - INVESTIGATION REQUIRED: insufficient evidence
    - DATA UNAVAILABLE: required data not retrieved

    Evidence hierarchy:
    1. Debian Security Tracker (primary for Debian-family packages)
    2. NVD version range evaluation
    3. Changelog evidence of fixes
    4. APT candidate status (supporting evidence only)
    """
    # Data unavailable check
    if not tracker_available:
        return STATUS_DATA_UNAVAILABLE

    tracker_match = tracker_evidence.get("tracker_match", False)
    tracker_assessment = tracker_evidence.get("tracker_assessment")
    release_exact = tracker_evidence.get("tracker_release_exact", False)

    # If tracker confirms vulnerable (version comparison succeeded)
    if tracker_match and tracker_assessment == "vulnerable":
        if release_exact:
            return STATUS_VULNERABLE
        else:
            # Fallback release match — treat as potentially vulnerable
            return STATUS_POTENTIALLY_VULNERABLE

    # If tracker shows uncertain (open with no fix, undetermined, etc.)
    if tracker_match and tracker_assessment == "uncertain":
        return STATUS_POTENTIALLY_VULNERABLE

    # No tracker match — the CVE wasn't found in the tracker for this package.
    # This often means the installed version is not vulnerable (tracker only
    # includes vulnerable/uncertain findings). Use other evidence.
    if not tracker_match:
        # NVD says outside vulnerable range — strong evidence of no vulnerability
        if nvd_assessment == "NO_MATCH":
            return STATUS_NO_KNOWN_VULNERABILITY

        # Strong changelog evidence of fix
        if changelog_strength == "STRONG_CHANGELOG_EVIDENCE":
            return STATUS_NO_KNOWN_VULNERABILITY

        # Supporting changelog evidence combined with up-to-date apt status
        # provides reasonable confidence the fix is installed
        if (changelog_strength == "SUPPORTING_CHANGELOG_EVIDENCE"
                and apt_update_status == "UP_TO_DATE_WITH_CANDIDATE"):
            return STATUS_NO_KNOWN_VULNERABILITY

        # Supporting changelog evidence alone: the CVE appears in a security
        # release but explicit fix wording was not established and nothing
        # confirms the installed version, so a person should check it.
        if changelog_strength == "SUPPORTING_CHANGELOG_EVIDENCE":
            return STATUS_INVESTIGATION_REQUIRED

        # NVD version match but no tracker confirmation — needs investigation
        if nvd_assessment in ("MATCH", "PARTIAL_MATCH"):
            return STATUS_INVESTIGATION_REQUIRED

        # Weak changelog evidence isn't sufficient
        if changelog_strength == "WEAK_CHANGELOG_EVIDENCE":
            return STATUS_INVESTIGATION_REQUIRED

        # No tracker match and no other useful evidence
        # For Debian packages, absence from tracker often means not vulnerable
        # (tracker filters out fixed packages), so this is likely safe
        return STATUS_LIKELY_SAFE

    # Shouldn't reach here, but default to investigation required
    return STATUS_INVESTIGATION_REQUIRED


def determine_investigation_priority(vulnerability_status, kev_listed):
    """Return how urgently a person should look at this CVE.

    Every assessed CVE comes from CISA KEV, so KEV listing only raises
    priority where the evidence points at the installed version. Raising
    INVESTIGATION REQUIRED too would rank it with POTENTIALLY VULNERABLE.
    """
    if vulnerability_status == STATUS_VULNERABLE:
        return "CRITICAL" if kev_listed else "HIGH"
    if vulnerability_status == STATUS_POTENTIALLY_VULNERABLE:
        return "HIGH" if kev_listed else "MEDIUM"
    if vulnerability_status == STATUS_INVESTIGATION_REQUIRED:
        return "MEDIUM"
    if vulnerability_status == STATUS_LIKELY_SAFE:
        return "LOW"
    return "LOW"


def calculate_risk_score(
    vulnerability_status,
    cvss_score,
    kev_listed,
    tracker_urgency,
    release_exact,
):
    """Calculate a practical risk score (0-100) based on evidence.

    Considers: CVSS severity, KEV status, tracker urgency, evidence quality.
    Returns a score and brief rationale.
    """
    if vulnerability_status == STATUS_DATA_UNAVAILABLE:
        return None, "Risk score unavailable: tracker data not retrieved"

    if vulnerability_status == STATUS_NO_KNOWN_VULNERABILITY:
        return 0, "No known vulnerability detected"

    # Base score from CVSS
    base_score = 0
    if isinstance(cvss_score, (int, float)):
        # Scale CVSS 0-10 to base 0-60
        base_score = min(60, cvss_score * 6)

    # KEV bonus: +25 points
    kev_bonus = 25 if kev_listed else 0

    # Urgency adjustment based on Debian tracker urgency
    urgency_bonus = 0
    if tracker_urgency:
        urgency_map = {
            "high": 10,
            "medium": 5,
            "low": 2,
            "unimportant": 0,
            "not yet assigned": 3,
        }
        urgency_bonus = urgency_map.get(tracker_urgency.lower(), 3)

    # Evidence quality adjustment
    evidence_modifier = 1.0
    if vulnerability_status == STATUS_POTENTIALLY_VULNERABLE:
        evidence_modifier = 0.7  # Lower confidence
    elif vulnerability_status == STATUS_INVESTIGATION_REQUIRED:
        evidence_modifier = 0.5  # Even lower confidence

    # Fallback release match reduces confidence
    if not release_exact:
        evidence_modifier *= 0.9

    raw_score = (base_score + kev_bonus + urgency_bonus) * evidence_modifier
    final_score = min(100, max(0, int(raw_score)))

    # Build rationale
    parts = []
    if isinstance(cvss_score, (int, float)):
        parts.append(f"CVSS {cvss_score}")
    if kev_listed:
        parts.append("KEV listed")
    if tracker_urgency and tracker_urgency.lower() in ("high", "medium"):
        parts.append(f"urgency:{tracker_urgency}")
    if not release_exact and vulnerability_status != STATUS_NO_KNOWN_VULNERABILITY:
        parts.append("fallback release")

    rationale = ", ".join(parts) if parts else "baseline assessment"

    return final_score, rationale


def load_current_trivy_report():
    """Load only a successful report explicitly authorized for this run."""
    # Missing or unrecognized authorization is not permission to consume
    # historical evidence; matching report and marker timestamps are not proof
    # that Trivy succeeded during this assessment run.
    if os.environ.get("EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN") != "1":
        return None
    assessment_run_id = os.environ.get("EAGLEWATCH_ASSESSMENT_RUN_ID")
    request_id = os.environ.get("EAGLEWATCH_TRIVY_REQUEST_ID")
    if not (_is_uuid(assessment_run_id) and _is_uuid(request_id)):
        return None
    report_path = REPORT_DIR / "trivy_evidence.json"
    status_path = REPORT_DIR / "trivy_scan_status.json"
    if not report_path.is_file() or not status_path.is_file():
        return None
    report = load_json("trivy_evidence.json")
    status = load_json("trivy_scan_status.json")
    if not (
        isinstance(status, dict)
        and status.get("status") == "SUCCESS"
        and isinstance(report, dict)
        and report.get("scan_status") == "SUCCESS"
        and status.get("last_successful_scan") == report.get("scanned_at")
        and status.get("assessment_run_id") == assessment_run_id
        and report.get("assessment_run_id") == assessment_run_id
        and status.get("request_id") == request_id
        and report.get("request_id") == request_id
        and isinstance(status.get("raw_sha256"), str)
        and status.get("raw_sha256") == report.get("raw_sha256")
    ):
        return None
    return report


def load_trivy_evidence_simple():
    """Load Trivy evidence if available and recent (within 24 hours)."""
    report_path = REPORT_DIR / "trivy_evidence.json"
    if not report_path.is_file():
        return None
    report = load_json("trivy_evidence.json")
    if not isinstance(report, dict) or report.get("scan_status") != "SUCCESS":
        return None
    # Check if scan is recent (within 24 hours)
    scanned_at = report.get("scanned_at")
    if isinstance(scanned_at, str):
        try:
            from datetime import datetime, timezone, timedelta
            scan_time = datetime.fromisoformat(scanned_at.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) - scan_time > timedelta(hours=24):
                print("Trivy evidence is stale (older than 24 hours)")
                return None
        except (ValueError, TypeError):
            pass
    return report


def _is_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def load_json(filename):
    path = REPORT_DIR / filename

    if not path.exists():
        print("Missing report:", filename)
        return None

    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        print("Could not read", path, ":", error)
        return None


def normalize(value):
    if not isinstance(value, str):
        return ""
    return value.lower().replace("_", "-").strip()


def parse_cpe(criteria):
    """Extract the CPE part, vendor and product fields."""
    if not isinstance(criteria, str):
        return None

    parts = criteria.split(":")

    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None

    return {
        "part": parts[2].lower(),
        "vendor": parts[3].lower(),
        "product": parts[4].lower(),
    }


def normalize_cpe_version_fields(cpe):
    """
    Convert NVD camelCase version fields to the snake_case
    field names expected by security.version_checker.
    """
    return {
        "vulnerable": cpe.get("vulnerable"),
        "version": cpe.get("version"),
        "version_start_including": cpe.get(
            "versionStartIncluding",
            cpe.get("version_start_including")
        ),
        "version_start_excluding": cpe.get(
            "versionStartExcluding",
            cpe.get("version_start_excluding")
        ),
        "version_end_including": cpe.get(
            "versionEndIncluding",
            cpe.get("version_end_including")
        ),
        "version_end_excluding": cpe.get(
            "versionEndExcluding",
            cpe.get("version_end_excluding")
        )
    }


def combine_results(values, operator="OR"):
    """Combine TRUE, FALSE and UNKNOWN using three-valued logic."""
    if not values:
        return None

    operator = str(operator).upper()

    if operator == "AND":
        if False in values:
            return False
        if all(value is True for value in values):
            return True
        return None

    if operator == "OR":
        if True in values:
            return True
        if all(value is False for value in values):
            return False
        return None

    return None


def invert_result(value):
    if value is None:
        return None
    return not value


def identify_product(candidate, cpe_info):
    """Identify products using explicit source-package mappings."""
    source_name = normalize(candidate.get("source_package"))

    vendor_product = (
        cpe_info["vendor"],
        cpe_info["product"]
    )

    if vendor_product in CPE_PRODUCT_MAPPINGS.get(source_name, set()):
        return "EXACT_CPE_PRODUCT_MATCH"

    if vendor_product in RELATED_PRODUCT_CANDIDATES.get(
        source_name, set()
    ):
        return "RELATED_PRODUCT_UNVERIFIED"

    return "NO_PRODUCT_MATCH"


def evaluate_cpe_match(cpe, candidate, evidence):
    """
    Evaluate one NVD CPE match.

    Only exact application-product mappings are version evaluated.
    Environmental CPEs remain unresolved unless a separate evaluator
    is implemented for their platform conditions.
    """
    if not isinstance(cpe, dict):
        return None

    criteria = cpe.get("criteria", "")
    cpe_info = parse_cpe(criteria)

    if not cpe_info:
        evidence["unresolved_conditions"].append({
            "criteria": criteria,
            "reason": "INVALID_OR_UNSUPPORTED_CPE"
        })
        return None

    if cpe_info["part"] != "a":
        evidence["environmental_conditions_unverified"] = True
        evidence["unresolved_conditions"].append({
            "criteria": criteria,
            "reason": "NON_APPLICATION_CPE"
        })
        return None

    if cpe.get("vulnerable") is False:
        evidence["environmental_conditions_unverified"] = True
        evidence["unresolved_conditions"].append({
            "criteria": criteria,
            "reason": "NON_VULNERABLE_ENVIRONMENTAL_CPE"
        })
        return None

    identity = identify_product(candidate, cpe_info)

    evidence["identity_classifications"].append(identity)

    evidence["cpe_products_seen"].append({
        "vendor": cpe_info["vendor"],
        "product": cpe_info["product"],
        "identity": identity,
        "criteria": criteria,
    })

    if identity != "EXACT_CPE_PRODUCT_MATCH":
        return None

    evidence["identity_match"] = True

    normalized_cpe = normalize_cpe_version_fields(cpe)

    try:
        version_result = is_version_affected(
            candidate.get("installed_version", ""),
            normalized_cpe
        )
    except (ValueError, RuntimeError) as error:
        evidence["version_errors"].append(str(error))
        return None

    evidence["vulnerable_cpe_evaluations"].append(version_result)

    return version_result


def evaluate_node(node, candidate, evidence):
    """Recursively evaluate an NVD configuration node."""
    if not isinstance(node, dict):
        return None

    results = []

    for cpe in node.get("cpeMatch", []):
        results.append(
            evaluate_cpe_match(cpe, candidate, evidence)
        )

    for child in node.get("children", []):
        results.append(
            evaluate_node(child, candidate, evidence)
        )

    result = combine_results(
        results,
        node.get("operator", "OR")
    )

    if node.get("negate", False):
        result = invert_result(result)

    return result


def evaluate_configurations(configurations, candidate, evidence):
    """
    Evaluate NVD configurations.

    Each configuration's own operator is respected. Multiple
    configurations are treated as alternatives (OR).
    """
    if not isinstance(configurations, list) or not configurations:
        return None

    configuration_results = []

    for configuration in configurations:
        if not isinstance(configuration, dict):
            configuration_results.append(None)
            continue

        nodes = configuration.get("nodes", [])

        node_results = [
            evaluate_node(node, candidate, evidence)
            for node in nodes
        ]

        configuration_results.append(
            combine_results(
                node_results,
                configuration.get("operator", "AND")
            )
        )

    return combine_results(configuration_results, "OR")


def extract_cvss(cve_record):
    """Extract the highest available CVSS base score."""
    best_score = None
    best_severity = "UNKNOWN"
    best_version = None

    for metric_type, entries in cve_record.get("cvss", {}).items():
        if not metric_type.startswith("cvssMetric"):
            continue

        for entry in entries:
            cvss_data = entry.get("cvss_data", {})
            score = cvss_data.get("baseScore")

            if not isinstance(score, (int, float)):
                continue

            if best_score is None or score > best_score:
                best_score = score
                best_severity = cvss_data.get(
                    "baseSeverity", "UNKNOWN"
                )
                best_version = cvss_data.get("version")

    return {
        "score": best_score,
        "severity": best_severity,
        "cvss_version": best_version
    }


def build_changelog_index(data):
    """Index validated changelog evidence by package and CVE."""
    index = {}

    if not isinstance(data, dict):
        return index

    for item in data.get("results", []):
        key = (
            normalize(item.get("package")),
            normalize(item.get("source_package")),
            item.get("cve_id"),
            item.get("installed_version")
        )
        index[key] = item

    return index


def get_changelog_evidence(candidate, changelog_index):
    key = (
        normalize(candidate.get("package")),
        normalize(candidate.get("source_package")),
        candidate.get("cve_id"),
        candidate.get("installed_version")
    )

    item = changelog_index.get(key)

    if not item:
        return {
            "changelog_evidence_strength": "NO_VALIDATED_RECORD",
            "changelog_distribution_context": "UNKNOWN",
            "changelog_verification_status": "UNVERIFIED",
            "changelog_version": None,
            "changelog_distribution": None,
            "changelog_explicit_fix_wording": False,
            "changelog_evidence_excerpt": None
        }

    return {
        "changelog_evidence_strength": item.get(
            "evidence_strength", "INSUFFICIENT_EVIDENCE"
        ),
        "changelog_distribution_context": item.get(
            "distribution_context", "UNKNOWN"
        ),
        "changelog_verification_status": item.get(
            "verification_status", "UNVERIFIED"
        ),
        "changelog_version": item.get("changelog_version"),
        "changelog_distribution": item.get("distribution"),
        "changelog_explicit_fix_wording": item.get(
            "explicit_fix_wording", False
        ),
        "changelog_evidence_excerpt": item.get("evidence_excerpt")
    }


def assess_candidate(
    candidate,
    enrichment,
    package_evidence,
    changelog_index,
    tracker_index=None,
    kev_index=None,
    tracker_available=True,
    trivy_report=None,
):
    cve_id = candidate.get("cve_id")
    package_name = candidate.get("package")
    installed_version = candidate.get("installed_version")

    # Handle None defaults for backward compatibility
    if tracker_index is None:
        tracker_index = {}
    if kev_index is None:
        kev_index = {}

    # Get KEV status for this CVE
    kev_entry = kev_index.get(cve_id.upper() if cve_id else "", {})
    is_kev_listed = bool(kev_entry)

    result = {
        "package": package_name,
        "source_package": candidate.get("source_package"),
        "installed_version": installed_version,
        "architecture": candidate.get("architecture"),
        "cve_id": cve_id,
        "vendor": candidate.get("vendor"),
        "product": candidate.get("product"),
        "kev_listed": is_kev_listed,
        "kev_details": kev_entry if is_kev_listed else None,
        "investigation_priority": "HIGH" if is_kev_listed else "NORMAL",
        "product_identity": "UNVERIFIED",
        "nvd_version_assessment": "UNKNOWN",
        "application_version_assessment": "UNKNOWN",
        "configuration_assessment": "UNKNOWN",
        "overall_assessment": "UNKNOWN",
        "environmental_conditions_assessment": "NOT_EVALUATED",
        "distribution_patch_status": "UNKNOWN",
        "confirmed_vulnerable": False,
        # New tracker-based fields
        "vulnerability_status": STATUS_INVESTIGATION_REQUIRED,
        "risk_score": None,
        "risk_rationale": None,
    }

    # Get tracker evidence (primary source for Debian-family packages)
    tracker_evidence = get_tracker_evidence(candidate, tracker_index)
    result.update({
        "tracker_match": tracker_evidence["tracker_match"],
        "tracker_assessment": tracker_evidence["tracker_assessment"],
        "tracker_status": tracker_evidence["tracker_status"],
        "tracker_urgency": tracker_evidence["tracker_urgency"],
        "tracker_fixed_version": tracker_evidence["tracker_fixed_version"],
        "tracker_matched_release": tracker_evidence["tracker_matched_release"],
        "tracker_release_exact": tracker_evidence["tracker_release_exact"],
    })

    result.update(
        get_changelog_evidence(candidate, changelog_index)
    )

    # Trivy is attached as provenance-rich supporting evidence only. It does
    # not overwrite NVD/configuration fields or confirmed-vulnerability state.
    if isinstance(trivy_report, dict) and trivy_report.get("scan_status") == "SUCCESS":
        from security.trivy_evidence import correlate_finding

        trivy_matches = []
        for finding in trivy_report.get("findings", []):
            if not isinstance(finding, dict):
                continue
            if str(finding.get("vulnerability_id", "")).casefold() != str(cve_id or "").casefold():
                continue
            trivy_matches.append(correlate_finding(finding, candidate))
        result["trivy_evidence"] = trivy_matches
        result["trivy_correlated_findings"] = sum(
            item["status"] == "POTENTIALLY_AFFECTED"
            for item in trivy_matches
        )

    package_info = package_evidence.get(package_name, {})

    result["apt_update_status"] = package_info.get(
        "update_status", "UNKNOWN"
    )

    cve_record = enrichment.get(cve_id)

    if not cve_record:
        result["reason"] = "NVD enrichment record unavailable."
        return result

    cvss = extract_cvss(cve_record)

    result["cvss_score"] = cvss["score"]
    result["cvss_severity"] = cvss["severity"]
    result["cvss_version"] = cvss["cvss_version"]

    evidence = {
        "identity_match": False,
        "identity_classifications": [],
        "cpe_products_seen": [],
        "environmental_conditions_unverified": False,
        "vulnerable_cpe_evaluations": [],
        "version_errors": [],
        "unresolved_conditions": []
    }

    configuration_result = evaluate_configurations(
        cve_record.get("configurations", []),
        candidate,
        evidence
    )

    identities = set(evidence["identity_classifications"])

    if "EXACT_CPE_PRODUCT_MATCH" in identities:
        result["product_identity"] = "EXACT_CPE_PRODUCT_MATCH"
    elif "RELATED_PRODUCT_UNVERIFIED" in identities:
        result["product_identity"] = "RELATED_PRODUCT_UNVERIFIED"
    elif identities:
        result["product_identity"] = "NO_PRODUCT_MATCH"

    evaluations = evidence["vulnerable_cpe_evaluations"]

    if any(value is True for value in evaluations):
        result["nvd_version_assessment"] = "VERSION_RANGE_MATCH"
        result["application_version_assessment"] = "MATCH"
    elif evaluations and all(value is False for value in evaluations):
        result["nvd_version_assessment"] = "OUTSIDE_LISTED_RANGES"
        result["application_version_assessment"] = "NO_MATCH"

    if configuration_result is True:
        result["configuration_assessment"] = "MATCH"
    elif configuration_result is False:
        result["configuration_assessment"] = "NO_MATCH"

    if (
        result["application_version_assessment"] == "MATCH"
        and result["configuration_assessment"] == "MATCH"
    ):
        result["overall_assessment"] = "MATCH"
    elif (
        result["application_version_assessment"] == "MATCH"
        and result["configuration_assessment"] == "UNKNOWN"
    ):
        result["overall_assessment"] = "PARTIAL_MATCH"
    elif result["configuration_assessment"] == "NO_MATCH":
        result["overall_assessment"] = "NO_MATCH"

    if evidence["environmental_conditions_unverified"]:
        result["environmental_conditions_assessment"] = "UNVERIFIED"

    if evidence["version_errors"]:
        result["version_evaluation_errors"] = evidence["version_errors"]

    if evidence["cpe_products_seen"]:
        result["cpe_product_evidence"] = evidence["cpe_products_seen"]

    if evidence["unresolved_conditions"]:
        result["unresolved_conditions"] = evidence["unresolved_conditions"]

    reason_parts = []

    if result["product_identity"] == "EXACT_CPE_PRODUCT_MATCH":
        reason_parts.append(
            "An explicit source-package-to-CPE product mapping matched."
        )
    elif result["product_identity"] == "RELATED_PRODUCT_UNVERIFIED":
        reason_parts.append(
            "A related CPE product was identified, but product identity "
            "has not been verified. Its version range was not evaluated."
        )
    else:
        reason_parts.append(
            "No exact source-package-to-CPE product mapping was found."
        )

    if result["application_version_assessment"] == "MATCH":
        reason_parts.append(
            "The installed upstream-version estimate matches at least "
            "one evaluated NVD application version range."
        )
    elif result["application_version_assessment"] == "NO_MATCH":
        reason_parts.append(
            "The evaluated application version is outside the listed "
            "NVD version ranges."
        )
    else:
        reason_parts.append(
            "Application version applicability could not be established."
        )

    if result["configuration_assessment"] == "MATCH":
        reason_parts.append(
            "The complete evaluated NVD configuration matched."
        )
    elif result["configuration_assessment"] == "NO_MATCH":
        reason_parts.append(
            "The evaluated NVD configuration did not match."
        )
    else:
        reason_parts.append(
            "The complete NVD configuration could not be evaluated."
        )

    if result["overall_assessment"] == "PARTIAL_MATCH":
        reason_parts.append(
            "Application evidence matched, but one or more configuration "
            "conditions remain unresolved."
        )

    if evidence["environmental_conditions_unverified"]:
        reason_parts.append(
            "Operating-system or hardware conditions remain unverified."
        )

    if package_info.get("update_status") == "UP_TO_DATE_WITH_CANDIDATE":
        reason_parts.append(
            "Installed version equals the current APT candidate; "
            "this does not establish CVE remediation."
        )

    strength = result["changelog_evidence_strength"]

    if strength == "STRONG_CHANGELOG_EVIDENCE":
        reason_parts.append(
            "Changelog explicitly states a fix and its version "
            "relationship is newer or equal. This does not independently "
            "confirm that the installed Kali package contains the fix."
        )
    elif strength == "SUPPORTING_CHANGELOG_EVIDENCE":
        reason_parts.append(
            "The CVE appears in a changelog security release, but "
            "explicit fix wording was not established."
        )
    elif strength == "WEAK_CHANGELOG_EVIDENCE":
        reason_parts.append(
            "The CVE appears in changelog text without clear remediation evidence."
        )

    if result["changelog_distribution_context"] == "NON_KALI_CHANGELOG":
        reason_parts.append(
            "Changelog distribution is not identified as Kali; "
            "distribution-specific patch status remains unverified."
        )

    result["reason"] = " ".join(reason_parts)

    # Determine final vulnerability status using all evidence
    result["vulnerability_status"] = determine_vulnerability_status(
        tracker_evidence,
        result["overall_assessment"],
        result["changelog_evidence_strength"],
        tracker_available,
        result.get("apt_update_status"),
    )

    # Calculate risk score
    risk_score, risk_rationale = calculate_risk_score(
        result["vulnerability_status"],
        result.get("cvss_score"),
        is_kev_listed,
        tracker_evidence.get("tracker_urgency"),
        tracker_evidence.get("tracker_release_exact", False),
    )
    result["risk_score"] = risk_score
    result["risk_rationale"] = risk_rationale

    result["investigation_priority"] = determine_investigation_priority(
        result["vulnerability_status"], is_kev_listed
    )

    # No automatic vulnerability or remediation confirmation.
    result["confirmed_vulnerable"] = False
    result["distribution_patch_status"] = "UNKNOWN"

    return result


def main():
    print("\n===== EagleWatch AI Integrated Risk Engine =====")

    candidates_data = load_json("vulnerability_candidates.json")
    enrichment_data = load_json("nvd_enrichment.json")
    kali_data = load_json("kali_package_report.json")
    changelog_data = load_json("validated_evidence.json")
    kev_data = load_json("kev_report.json")
    trivy_data = load_current_trivy_report() or load_trivy_evidence_simple()
    inventory_data = (
        load_json("software_inventory.json")
        if (REPORT_DIR / "software_inventory.json").is_file()
        else {}
    )

    # Load Debian Security Tracker report (primary evidence source)
    tracker_result = load_debian_tracker_report()
    tracker_data = tracker_result["data"]
    tracker_available = tracker_result["status"] == "available"

    if tracker_result["status"] == "unavailable":
        print(
            "Warning: Debian Security Tracker report not found. "
            "Tracker-based assessments will be unavailable."
        )
    elif tracker_result["status"] == "error":
        print(
            "Warning: Debian Security Tracker report could not be read. "
            "Tracker-based assessments will be unavailable."
        )
    else:
        print(f"Loaded Debian Security Tracker: {tracker_data.get('total_findings', 0)} findings")

    if (
        candidates_data is None
        or enrichment_data is None
        or kali_data is None
    ):
        print("Required reports are missing. Cannot continue.")
        return

    if changelog_data is None:
        print(
            "Warning: validated changelog evidence is unavailable. "
            "Continuing without changelog evidence."
        )
        changelog_data = {"results": []}

    if kev_data is None:
        print(
            "Warning: CISA KEV data is unavailable. "
            "KEV prioritization will not be applied."
        )
        kev_data = {"vulnerabilities": []}

    enrichment = {
        item["cve_id"]: item
        for item in enrichment_data.get("vulnerabilities", [])
        if item.get("cve_id")
    }

    package_evidence = {
        item["package"]: item
        for item in kali_data.get("packages", [])
        if item.get("package")
    }

    changelog_index = build_changelog_index(changelog_data)
    tracker_index = build_tracker_index(tracker_data)
    kev_index = build_kev_index(kev_data)

    candidates = candidates_data.get("candidates", [])
    inventory = (
        inventory_data.get("software", [])
        if isinstance(inventory_data, dict)
        else []
    )
    if not isinstance(inventory, list):
        inventory = []

    print(f"Built tracker index: {len(tracker_index)} CVE/package combinations")
    print(f"Built KEV index: {len(kev_index)} known exploited vulnerabilities")

    from security.trivy_evidence import correlate_findings
    trivy_findings = (
        trivy_data.get("findings", [])
        if isinstance(trivy_data, dict)
        else []
    )
    trivy_collections = correlate_findings(
        trivy_findings, inventory, candidates
    )

    assessments = []

    for candidate in candidates:
        assessments.append(
            assess_candidate(
                candidate,
                enrichment,
                package_evidence,
                changelog_index,
                tracker_index,
                kev_index,
                tracker_available,
                trivy_data,
            )
        )

    # Count vulnerability statuses
    status_counts = {}
    for item in assessments:
        status = item.get("vulnerability_status", STATUS_INVESTIGATION_REQUIRED)
        status_counts[status] = status_counts.get(status, 0) + 1

    # Count priority levels
    priority_counts = {}
    for item in assessments:
        priority = item.get("investigation_priority", "NORMAL")
        priority_counts[priority] = priority_counts.get(priority, 0) + 1

    # Count tracker matches
    tracker_match_count = sum(
        1 for item in assessments if item.get("tracker_match", False)
    )
    tracker_exact_match_count = sum(
        1 for item in assessments
        if item.get("tracker_match") and item.get("tracker_release_exact")
    )

    # Count KEV-listed items
    kev_listed_count = sum(
        1 for item in assessments if item.get("kev_listed", False)
    )

    report = {
        "tool": "EagleWatch AI",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_assessments": len(assessments),
        # New vulnerability status summary
        "vulnerability_status_counts": status_counts,
        "investigation_priority_counts": priority_counts,
        # Tracker evidence summary
        "tracker_evidence": {
            "status": "available" if tracker_available else "unavailable",
            "total_findings": tracker_data.get("total_findings", 0) if tracker_data else 0,
            "matched_to_candidates": tracker_match_count,
            "exact_release_matches": tracker_exact_match_count,
            "fallback_release_matches": tracker_match_count - tracker_exact_match_count,
        },
        # KEV summary
        "kev_evidence": {
            "total_in_catalog": len(kev_index),
            "matched_to_candidates": kev_listed_count,
        },
        # Legacy fields for dashboard compatibility
        "confirmed_vulnerabilities": sum(
            item["confirmed_vulnerable"] for item in assessments
        ),
        "configuration_matches": sum(
            item["configuration_assessment"] == "MATCH"
            for item in assessments
        ),
        "configuration_no_matches": sum(
            item["configuration_assessment"] == "NO_MATCH"
            for item in assessments
        ),
        "configuration_unknown": sum(
            item["configuration_assessment"] == "UNKNOWN"
            for item in assessments
        ),
        "partial_matches": sum(
            item["overall_assessment"] == "PARTIAL_MATCH"
            for item in assessments
        ),
        "overall_assessment_counts": {},
        "product_identity_counts": {},
        "changelog_evidence_counts": {},
        "trivy_evidence": {
            "status": "SUCCESS" if trivy_data is not None else "UNAVAILABLE",
            "correlated_findings": trivy_collections["correlated"],
            "unmatched_findings": trivy_collections["unmatched"],
            "conflicting_findings": trivy_collections["conflicting"],
            "unresolved_findings": trivy_collections["unresolved"],
            "counts": {
                "correlated": len(trivy_collections["correlated"]),
                "unmatched": len(trivy_collections["unmatched"]),
                "conflicting": len(trivy_collections["conflicting"]),
                "unresolved": len(trivy_collections["unresolved"]),
            },
        },
        "note": (
            "The Debian Security Tracker is used as the primary evidence "
            "source for installed package vulnerability status. NVD provides "
            "CVSS severity and descriptions. CISA KEV prioritizes known "
            "exploited vulnerabilities. Fallback release matches (Debian "
            "releases used when Kali data is unavailable) are flagged as "
            "potentially vulnerable rather than confirmed. AI components "
            "explain findings and recommend actions but do not determine "
            "vulnerability status. No assessment is automatically marked "
            "confirmed vulnerable."
        ),
        "assessments": assessments
    }

    for item in assessments:
        identity = item["product_identity"]
        report["product_identity_counts"][identity] = (
            report["product_identity_counts"].get(identity, 0) + 1
        )

        strength = item["changelog_evidence_strength"]
        report["changelog_evidence_counts"][strength] = (
            report["changelog_evidence_counts"].get(strength, 0) + 1
        )

        overall = item["overall_assessment"]
        report["overall_assessment_counts"][overall] = (
            report["overall_assessment_counts"].get(overall, 0) + 1
        )

    REPORT_DIR.mkdir(exist_ok=True)
    output_path = REPORT_DIR / "risk_report.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("Candidates assessed:", len(assessments))

    print("\nVulnerability Status Summary:")
    for status, count in sorted(report["vulnerability_status_counts"].items()):
        print(f"  {status}: {count}")

    print("\nInvestigation Priority:")
    for priority, count in sorted(report["investigation_priority_counts"].items()):
        print(f"  {priority}: {count}")

    print("\nTracker Evidence:")
    te = report["tracker_evidence"]
    print(f"  Status: {te['status']}")
    print(f"  Tracker findings matched: {te['matched_to_candidates']}")
    print(f"  Exact release matches: {te['exact_release_matches']}")
    print(f"  Fallback release matches: {te['fallback_release_matches']}")

    print(f"\nKEV-listed vulnerabilities: {report['kev_evidence']['matched_to_candidates']}")

    print("\nLegacy NVD Assessments:")
    print("  Configuration matches:", report["configuration_matches"])
    print("  Configuration no matches:", report["configuration_no_matches"])
    print("  Configuration unknown:", report["configuration_unknown"])

    print("\nProduct identity:")
    for status, count in sorted(report["product_identity_counts"].items()):
        print(f"  {status}: {count}")

    print("\nChangelog evidence:")
    for status, count in sorted(report["changelog_evidence_counts"].items()):
        print(f"  {status}: {count}")

    print("\nRisk report saved:", output_path)

    print("\nFirst 10 assessments:")
    for item in assessments[:10]:
        print(
            item["package"],
            "|", item["cve_id"],
            "| Status:", item.get("vulnerability_status", "UNKNOWN"),
            "| Priority:", item.get("investigation_priority", "NORMAL"),
            "| Score:", item.get("risk_score", "N/A"),
            "| KEV:", "Yes" if item.get("kev_listed") else "No",
            "| Tracker:", "Match" if item.get("tracker_match") else "No",
            "| Severity:", item.get("cvss_severity", "UNKNOWN")
        )


if __name__ == "__main__":
    main()
