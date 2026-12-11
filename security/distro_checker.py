
import json
import subprocess
from pathlib import Path


def get_os_information():
    info = {}

    with open("/etc/os-release", "r", encoding="utf-8") as file:
        for line in file:
            if "=" in line:
                key, value = line.strip().split("=", 1)
                info[key] = value.strip('"')

    return info


def get_package_information(package):
    try:
        result = subprocess.run(
            [
                "dpkg-query",
                "-W",
                "-f=${binary:Package}\t${Version}\t${source:Package}\n",
                package
            ],
            capture_output=True,
            text=True,
            check=True
        )

        parts = result.stdout.strip().split("\t")

        if len(parts) != 3:
            return None

        return {
            "binary_package": parts[0],
            "installed_version": parts[1],
            "source_package": parts[2]
        }

    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def assess_distribution(os_info):
    distro = os_info.get("ID", "unknown").lower()

    if distro == "kali":
        return {
            "distribution": "Kali Linux",
            "suite": "kali-rolling",
            "security_status": "UNVERIFIED",
            "reason": (
                "Debian tracker results cannot automatically "
                "confirm Kali package security status."
            ),
            "reference": "https://pkg.kali.org/"
        }

    if distro == "debian":
        return {
            "distribution": "Debian",
            "suite": os_info.get("VERSION_CODENAME", "unknown"),
            "security_status": "DEBIAN_TRACKER_CHECK_REQUIRED",
            "reference": "https://security-tracker.debian.org/tracker/"
        }

    return {
        "distribution": distro,
        "suite": os_info.get("VERSION_CODENAME", "unknown"),
        "security_status": "UNSUPPORTED_DISTRIBUTION",
        "reason": "No distribution-specific security integration available."
    }


def main():
    print("\n===== EagleWatch AI Distribution Checker =====")

    os_info = get_os_information()

    distro_status = assess_distribution(os_info)

    chromium = get_package_information("chromium")

    report = {
        "tool": "EagleWatch AI",
        "operating_system": os_info.get("PRETTY_NAME"),
        "distribution_assessment": distro_status,
        "package": chromium
    }

    Path("reports").mkdir(exist_ok=True)

    with open(
        "reports/distro_security_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("Operating system:", report["operating_system"])

    if chromium:
        print("Package:", chromium["binary_package"])
        print("Version:", chromium["installed_version"])
        print("Source package:", chromium["source_package"])

    print("Security status:", distro_status["security_status"])
    print("Reason:", distro_status.get("reason", "Further checking required."))
    print("Report saved: reports/distro_security_report.json")


if __name__ == "__main__":
    main()
