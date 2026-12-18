"""Collect Debian Security Tracker advisories for installed packages.

Retrieves the Debian Security Tracker JSON feed, matches against the local
software inventory by source package name, and identifies CVEs affecting
installed versions using Debian's version comparison semantics.
"""

import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import requests

# Add project root to sys.path for standalone runs.
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from security.debian_version import compare_versions

TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
REPORT_DIR = BASE_DIR / "reports"
INVENTORY_FILE = REPORT_DIR / "software_inventory.json"
OUTPUT_FILE = REPORT_DIR / "debian_security_report.json"

# Request settings.
REQUEST_TIMEOUT = 90
USER_AGENT = "EagleWatch-AI/1.0 (Debian Security Tracker monitor)"

# Cache the tracker data for the duration of this process to avoid repeat
# downloads during sequential runs.
_TRACKER_CACHE = None
_TRACKER_CACHE_TIME = None
CACHE_DURATION_SECONDS = 300

# Cache version comparisons to avoid repeated dpkg subprocess calls.
# Key: (installed_version, fixed_version), Value: bool or None
_VERSION_COMPARISON_CACHE = {}


def fetch_tracker_data(force_refresh=False):
    """Retrieve and parse the Debian Security Tracker JSON feed.

    Returns a dict mapping source package names to CVE records.
    Raises requests.RequestException on network failure.
    """
    global _TRACKER_CACHE, _TRACKER_CACHE_TIME

    now = datetime.now(timezone.utc)

    if (
        not force_refresh
        and _TRACKER_CACHE is not None
        and _TRACKER_CACHE_TIME is not None
    ):
        age = (now - _TRACKER_CACHE_TIME).total_seconds()
        if age < CACHE_DURATION_SECONDS:
            return _TRACKER_CACHE

    headers = {"User-Agent": USER_AGENT}

    response = requests.get(
        TRACKER_URL,
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    response.raise_for_status()

    tracker_data = response.json()

    if not isinstance(tracker_data, dict):
        raise ValueError("Tracker response is not a JSON object")

    _TRACKER_CACHE = tracker_data
    _TRACKER_CACHE_TIME = now

    return tracker_data


def load_software_inventory():
    """Load the software inventory report.

    Returns a list of installed package records.
    Raises FileNotFoundError or json.JSONDecodeError on failure.
    """
    with INVENTORY_FILE.open("r", encoding="utf-8") as file:
        inventory = json.load(file)

    software = inventory.get("software")
    if not isinstance(software, list):
        raise ValueError("Invalid software inventory structure")

    return software


def identify_distribution():
    """Return the Debian release codename (e.g., 'bookworm', 'sid').

    Looks for a recognizable Debian or derivative identifier.
    Returns 'unknown' if not determinable.
    """
    # Check common release files.
    release_files = [
        Path("/etc/os-release"),
        Path("/etc/debian_version"),
    ]

    codename = None

    try:
        with Path("/etc/os-release").open("r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                # Kali uses VERSION_CODENAME or ID_LIKE
                if line.startswith("VERSION_CODENAME="):
                    codename = line.split("=", 1)[1].strip('"').lower()
                    break
                # Fallback to ID for identifying the distribution family
    except (OSError, ValueError):
        pass

    if codename:
        return codename

    # On Kali, the upstream Debian codename may differ from the rolling name.
    # Map common cases.
    try:
        with Path("/etc/debian_version").open("r", encoding="utf-8") as file:
            debian_version = file.read().strip()
            # Kali/sid-based systems often report "sid" or "trixie/sid"
            if "/" in debian_version:
                parts = debian_version.split("/")
                # Prefer the named codename over "sid" if present
                codename = parts[0] if parts[0] != "sid" else parts[-1]
            elif debian_version in ("sid", "testing", "unstable"):
                codename = "sid"
            else:
                # Could be a numeric version; map to codename
                codename = debian_version.split(".")[0]
    except (OSError, ValueError):
        pass

    return codename or "unknown"


def version_is_affected(installed_version, fixed_version, status):
    """Determine if installed_version is affected by a CVE.

    Returns:
        True: installed version is older than the fixed version (vulnerable)
        False: installed version is at or above the fixed version (not affected)
        None: cannot determine (missing data or comparison error)
    """
    # Status "resolved" with fixed_version "0" means not affected in Debian.
    # This is a Debian-specific convention indicating the issue does not apply.
    if status == "resolved" and fixed_version == "0":
        return False

    # Status "undetermined" means we cannot assess.
    if status == "undetermined":
        return None

    # Status "open" with no fixed version means the issue is acknowledged but
    # not yet fixed. Without a fixed version to compare, we cannot confirm
    # vulnerability — treat as uncertain/potentially affected.
    if status == "open" and not fixed_version:
        return None

    # No fixed version (and not explicitly resolved with "0") — cannot assess.
    if not fixed_version or fixed_version == "0":
        return None

    # Check cache first to avoid repeated dpkg subprocess calls.
    cache_key = (installed_version, fixed_version)
    if cache_key in _VERSION_COMPARISON_CACHE:
        return _VERSION_COMPARISON_CACHE[cache_key]

    # Compare versions using Debian's dpkg comparison.
    try:
        result = compare_versions(installed_version, "lt", fixed_version)
        _VERSION_COMPARISON_CACHE[cache_key] = result
        return result
    except (ValueError, RuntimeError):
        # Malformed version or dpkg unavailable — cache as uncertain.
        _VERSION_COMPARISON_CACHE[cache_key] = None
        return None


def match_vulnerabilities(tracker_data, software, distribution):
    """Match installed packages against tracker data.

    Returns a list of vulnerability findings.
    """
    findings = []
    source_packages_checked = set()

    # Build a lookup by source package name for efficiency
    packages_by_source = {}
    for package in software:
        source = package.get("source_package") or package.get("name")
        if source not in packages_by_source:
            packages_by_source[source] = []
        packages_by_source[source].append(package)

    for source_package, installed_packages in packages_by_source.items():
        source_packages_checked.add(source_package)

        cve_records = tracker_data.get(source_package)
        if not isinstance(cve_records, dict):
            continue

        for cve_id, cve_data in cve_records.items():
            if not isinstance(cve_data, dict):
                continue

            releases = cve_data.get("releases", {})
            description = cve_data.get("description", "")
            scope = cve_data.get("scope", "")

            # Check the specific distribution and fallback options.
            release_data = None
            matched_release = None
            release_match_exact = False

            # Try exact match first, then fallbacks.
            if distribution in releases:
                release_data = releases[distribution]
                matched_release = distribution
                release_match_exact = True
            else:
                # Fall back to common Debian releases.
                for candidate in ("sid", "trixie", "bookworm"):
                    if candidate in releases:
                        release_data = releases[candidate]
                        matched_release = candidate
                        release_match_exact = False
                        break

            if not isinstance(release_data, dict):
                continue

            status = release_data.get("status", "")
            urgency = release_data.get("urgency", "")
            fixed_version = release_data.get("fixed_version", "")

            # For each binary package from this source
            for package in installed_packages:
                installed_version = package.get("version", "")
                binary_name = package.get("name", "")

                if not installed_version:
                    continue

                affected = version_is_affected(
                    installed_version, fixed_version, status
                )

                # Only include findings where package appears affected or
                # status is uncertain
                if affected is False:
                    continue

                # Determine assessment label.
                if affected is True:
                    assessment = "vulnerable"
                else:
                    assessment = "uncertain"

                finding = {
                    "binary_package": binary_name,
                    "source_package": source_package,
                    "installed_version": installed_version,
                    "architecture": package.get("architecture", ""),
                    "cve_id": cve_id,
                    "description": description[:500] if description else "",
                    "tracker_status": status,
                    "urgency": urgency,
                    "fixed_version": fixed_version if fixed_version else None,
                    "matched_release": matched_release,
                    "release_match_exact": release_match_exact,
                    "assessment": assessment,
                    "tracker_url": (
                        f"https://security-tracker.debian.org/tracker/{cve_id}"
                    ),
                }

                findings.append(finding)

    return findings, len(source_packages_checked)


def collect_debian_security():
    """Run the Debian Security Tracker collection.

    Fetches tracker data, loads software inventory, matches vulnerabilities,
    and writes the report. Raises on unrecoverable errors.
    """
    global _VERSION_COMPARISON_CACHE
    _VERSION_COMPARISON_CACHE = {}  # Clear cache for fresh comparisons

    print("\n===== EagleWatch AI Debian Security Tracker =====")
    print("Connecting to Debian Security Tracker...")

    # Load software inventory first — fail early if not available
    try:
        software = load_software_inventory()
        print(f"Loaded {len(software)} packages from software inventory")
    except FileNotFoundError:
        raise RuntimeError(
            "Software inventory not found. Run the inventory stage first."
        )
    except (json.JSONDecodeError, ValueError) as error:
        raise RuntimeError(f"Invalid software inventory: {error}")

    # Identify the distribution for release matching
    distribution = identify_distribution()
    print(f"Detected distribution: {distribution}")

    # Fetch tracker data
    try:
        tracker_data = fetch_tracker_data()
        print(f"Retrieved tracker data for {len(tracker_data)} source packages")
    except requests.RequestException as error:
        raise RuntimeError(
            f"Failed to retrieve Debian Security Tracker data: {error}"
        )
    except (ValueError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Invalid tracker data format: {error}")

    # Match vulnerabilities
    findings, source_packages_checked = match_vulnerabilities(
        tracker_data, software, distribution
    )

    # Categorize findings
    vulnerable_count = sum(
        1 for f in findings if f["assessment"] == "vulnerable"
    )
    uncertain_count = sum(
        1 for f in findings if f["assessment"] == "uncertain"
    )

    # Build report
    report = {
        "tool": "EagleWatch AI",
        "source": "Debian Security Tracker",
        "source_url": TRACKER_URL,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "distribution": distribution,
        "total_installed_packages": len(software),
        "source_packages_checked": source_packages_checked,
        "total_findings": len(findings),
        "vulnerable_count": vulnerable_count,
        "uncertain_count": uncertain_count,
        "findings": findings,
    }

    # Write report atomically
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    fd, temp_path = tempfile.mkstemp(
        prefix=".debian_security_report.",
        suffix=".tmp",
        dir=REPORT_DIR,
    )
    temp_file = Path(temp_path)

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_file, OUTPUT_FILE)
    finally:
        try:
            temp_file.unlink(missing_ok=True)
        except OSError:
            pass

    print(f"\nTotal findings: {len(findings)}")
    print(f"  Vulnerable: {vulnerable_count}")
    print(f"  Uncertain: {uncertain_count}")
    print(f"Report saved to: {OUTPUT_FILE}")

    return report


def main():
    """Entry point for standalone execution."""
    try:
        collect_debian_security()
        return 0
    except RuntimeError as error:
        print(f"\n[ERROR] {error}")
        return 1
    except Exception as error:
        print(f"\n[ERROR] Unexpected error: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
