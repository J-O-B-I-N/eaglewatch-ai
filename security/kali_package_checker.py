
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from security.debian_version import compare_versions


def get_package_evidence(package):
    try:
        result = subprocess.run(
            ["apt-cache", "policy", package],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            return None

        installed = None
        candidate = None
        repository = None

        for line in result.stdout.splitlines():
            line = line.strip()

            if line.startswith("Installed:"):
                installed = line.split(":", 1)[1].strip()

            elif line.startswith("Candidate:"):
                candidate = line.split(":", 1)[1].strip()

            elif "http.kali.org/kali" in line:
                repository = line.strip()

        if not installed or installed == "(none)":
            status = "NOT_INSTALLED"
        elif not candidate or candidate == "(none)":
            status = "NO_CANDIDATE_AVAILABLE"
        else:
            try:
                if compare_versions(installed, "eq", candidate):
                    status = "UP_TO_DATE_WITH_CANDIDATE"
                elif compare_versions(installed, "lt", candidate):
                    status = "UPDATE_AVAILABLE"
                else:
                    status = "INSTALLED_VERSION_NEWER_THAN_CANDIDATE"
            except (ValueError, RuntimeError):
                status = "VERSION_COMPARISON_UNKNOWN"

        return {
            "package": package,
            "installed_version": installed,
            "candidate_version": candidate,
            "repository": repository,
            "update_status": status,
            "cve_status": "UNKNOWN"
        }

    except (subprocess.TimeoutExpired, FileNotFoundError) as error:
        print("Package lookup error:", error)
        return None


def main():
    print("\n===== EagleWatch AI Kali Package Checker =====")

    packages = ["chromium", "php8.4", "git", "apache2"]

    results = []

    for package in packages:
        evidence = get_package_evidence(package)

        if evidence:
            results.append(evidence)

            print(
                package,
                "| Installed:", evidence["installed_version"],
                "| Candidate:", evidence["candidate_version"],
                "| Status:", evidence["update_status"]
            )

    report = {
        "tool": "EagleWatch AI",
        "source": "Local Kali APT package metadata",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "distribution": "Kali Linux Rolling",
        "total_packages_checked": len(results),
        "note": (
            "APT candidate status does not establish whether a "
            "specific CVE is fixed."
        ),
        "packages": results
    }

    Path("reports").mkdir(exist_ok=True)

    with open(
        "reports/kali_package_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("\nReport saved: reports/kali_package_report.json")


if __name__ == "__main__":
    main()
