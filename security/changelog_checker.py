
import gzip
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

CANDIDATE_PATH = Path("reports/vulnerability_candidates.json")
REPORT_PATH = Path("reports/changelog_evidence.json")


def compare_versions(installed, changelog):
    """Compare Debian package versions."""
    try:
        result = subprocess.run(
            ["dpkg", "--compare-versions", installed, "ge", changelog],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode == 0:
            return "INSTALLED_VERSION_NEWER_OR_EQUAL"

        if result.returncode == 1:
            return "INSTALLED_VERSION_OLDER"

        return "VERSION_RELATION_UNKNOWN"

    except (OSError, subprocess.TimeoutExpired):
        return "VERSION_RELATION_UNKNOWN"


def get_changelog_path(package):
    """Find a package's Debian changelog."""
    if not re.fullmatch(r"[A-Za-z0-9.+-]+", package or ""):
        return None

    directory = Path("/usr/share/doc") / package

    for filename in ("changelog.Debian.gz", "changelog.Debian"):
        path = directory / filename

        if path.is_file():
            return path

    return None


def read_changelog(path):
    """Read compressed or plain changelog text."""
    if str(path).endswith(".gz"):
        with gzip.open(
            path, "rt", encoding="utf-8", errors="replace"
        ) as file:
            return file.read()

    return path.read_text(encoding="utf-8", errors="replace")


def find_cve_entry(changelog_text, cve_id):
    """Return the complete release entry containing the CVE."""
    headings = list(re.finditer(
        r"^([A-Za-z0-9.+-]+) \(([^)]+)\) ([^;]+);[^\n]*",
        changelog_text,
        re.MULTILINE
    ))

    for index, heading in enumerate(headings):
        start = heading.start()
        end = (
            headings[index + 1].start()
            if index + 1 < len(headings)
            else len(changelog_text)
        )

        stanza = changelog_text[start:end]

        if re.search(rf"\b{re.escape(cve_id)}\b", stanza, re.IGNORECASE):
            return {
                "changelog_package": heading.group(1),
                "changelog_version": heading.group(2),
                "distribution": heading.group(3).strip(),
                "evidence_text": stanza.strip()
            }

    return None


def classify_evidence(entry):
    """Classify wording without claiming the binary is fixed."""
    text = entry.lower()

    # Explicit remediation wording associated with a CVE.
    explicit_fix_patterns = [
        r"\bfix(?:es|ed)?\s+(?:for\s+)?cve-\d{4}-\d+",
        r"\bfix(?:es|ed)?\s+.*cve-\d{4}-\d+",
        r"\b(?:includes?|included)\s+.*fix(?:es)?\s+for\s+cve-\d{4}-\d+",
        r"\baddress(?:es|ed)?\s+cve-\d{4}-\d+",
        r"\bresolve(?:s|d)?\s+cve-\d{4}-\d+"
    ]

    if any(re.search(pattern, text) for pattern in explicit_fix_patterns):
        return "FIX_EXPLICITLY_STATED"

    # A security release label is supporting evidence, not proof of a fix.
    security_release_patterns = [
        r"\bsecurity release\b",
        r"\bsecurity update\b",
        r"\bsecurity fix(?:es)?\b"
    ]

    if any(re.search(pattern, text) for pattern in security_release_patterns):
        return "CVE_LISTED_IN_SECURITY_RELEASE"

    return "CVE_MENTIONED_OTHER_CONTEXT"


def check_candidate(candidate):
    """Collect changelog evidence for one candidate."""
    package = candidate.get("source_package") or candidate.get("package")
    installed_version = candidate.get("installed_version")
    cve_id = candidate.get("cve_id")

    result = {
        "package": candidate.get("package"),
        "source_package": package,
        "installed_version": installed_version,
        "cve_id": cve_id,
        "match_type": candidate.get("match_type"),
        "match_methods": candidate.get("match_methods", []),
        "confirmed_vulnerable": False,
        "verification_status": "UNVERIFIED",
        "checked_at": datetime.now(timezone.utc).isoformat()
    }

    if not package or not installed_version or not cve_id:
        result["evidence_status"] = "INSUFFICIENT_CANDIDATE_DATA"
        return result

    if not re.fullmatch(r"CVE-\d{4}-\d+", cve_id, re.IGNORECASE):
        result["evidence_status"] = "INVALID_CVE_ID"
        return result

    changelog_path = get_changelog_path(package)
    result["changelog_path"] = (
        str(changelog_path) if changelog_path else None
    )

    if not changelog_path:
        result["evidence_status"] = "CHANGELOG_NOT_FOUND"
        return result

    try:
        changelog_text = read_changelog(changelog_path)
        entry = find_cve_entry(changelog_text, cve_id)

        if not entry:
            result["evidence_status"] = "NO_CHANGELOG_EVIDENCE"
            result["version_relation"] = "UNKNOWN"
            return result

        result.update(entry)

        result["evidence_status"] = classify_evidence(
            entry["evidence_text"]
        )

        result["version_relation"] = compare_versions(
            installed_version,
            entry["changelog_version"]
        )

    except (OSError, EOFError, gzip.BadGzipFile) as error:
        result["evidence_status"] = "CHANGELOG_READ_ERROR"
        result["error"] = str(error)

    return result


def main():
    if not CANDIDATE_PATH.is_file():
        print("Candidate report not found:", CANDIDATE_PATH)
        return

    with CANDIDATE_PATH.open(encoding="utf-8") as file:
        candidate_report = json.load(file)

    candidates = candidate_report.get("candidates", [])

    if not isinstance(candidates, list):
        print("Invalid candidate report: candidates must be a list.")
        return

    results = []
    cache = {}

    for index, candidate in enumerate(candidates, start=1):
        package = candidate.get("source_package") or candidate.get("package")
        cve_id = candidate.get("cve_id")
        version = candidate.get("installed_version")

        cache_key = (package, cve_id, version)

        if cache_key not in cache:
            cache[cache_key] = check_candidate(candidate)

        result = cache[cache_key].copy()

        # Preserve the identity of each original binary package.
        result["package"] = candidate.get("package")
        result["source_package"] = package
        result["match_methods"] = candidate.get("match_methods", [])

        results.append(result)

        if index % 10 == 0 or index == len(candidates):
            print(f"Processed {index}/{len(candidates)} candidates")

    counts = {}
    version_counts = {}

    for result in results:
        status = result["evidence_status"]
        relation = result.get("version_relation", "UNKNOWN")

        counts[status] = counts.get(status, 0) + 1
        version_counts[relation] = version_counts.get(relation, 0) + 1

    report = {
        "tool": "EagleWatch Changelog Evidence Checker",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_candidates": len(candidates),
        "unique_checks": len(cache),
        "verification_policy": (
            "Changelog mentions and version comparisons are evidence only. "
            "They do not independently confirm vulnerability or remediation."
        ),
        "evidence_counts": counts,
        "version_relation_counts": version_counts,
        "results": results
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)

    REPORT_PATH.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n===== EagleWatch Changelog Evidence Summary =====")
    print("Total candidates:", len(candidates))
    print("Unique checks:", len(cache))

    print("\nEvidence classifications:")
    for status, count in sorted(counts.items()):
        print(f"{status}: {count}")

    print("\nVersion relationships:")
    for status, count in sorted(version_counts.items()):
        print(f"{status}: {count}")

    print("\nReport saved to:", REPORT_PATH)


if __name__ == "__main__":
    main()
