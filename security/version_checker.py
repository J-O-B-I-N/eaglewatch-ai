
import re
import subprocess


def compare_versions(installed, boundary, operator):
    """Compare Debian-compatible versions using dpkg."""
    allowed = {"lt", "le", "eq", "ge", "gt"}

    if operator not in allowed:
        raise ValueError("Unsupported comparison operator")

    result = subprocess.run(
        ["dpkg", "--compare-versions", installed, operator, boundary],
        capture_output=True,
        text=True
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(
            result.stderr or "Version comparison failed"
        )

    return result.returncode == 0


def extract_upstream_version(package_version):
    """
    Extract a likely upstream version from a Debian package version.

    This is a heuristic. It cannot establish whether Debian or Kali
    backported a security fix.
    """
    if not isinstance(package_version, str) or not package_version:
        return None

    version = package_version

    # Remove Debian epoch.
    if ":" in version:
        version = version.split(":", 1)[1]

    # Remove Debian revision.
    version = version.rsplit("-", 1)[0]

    if not re.match(r"^[0-9][A-Za-z0-9.+~]*$", version):
        return None

    return version


def is_version_affected(installed, cpe_match):
    """
    Evaluate an NVD CPE version.

    Returns:
        True  - version matches the listed range or exact version
        False - version is outside the listed range or differs
        None  - comparison is unavailable or unsafe

    This is not proof of distribution-specific vulnerability.
    """

    if not isinstance(cpe_match, dict):
        return None

    if cpe_match.get("vulnerable") is not True:
        return None

    upstream_version = extract_upstream_version(installed)

    if not upstream_version:
        return None

    exact_version = cpe_match.get("version")

    start_in = cpe_match.get("version_start_including")
    start_ex = cpe_match.get("version_start_excluding")
    end_in = cpe_match.get("version_end_including")
    end_ex = cpe_match.get("version_end_excluding")

    # NVD may use "*" or "-" to indicate an unspecified version.
    if exact_version and exact_version not in ("*", "-"):
        try:
            return compare_versions(
                upstream_version,
                exact_version,
                "eq"
            )
        except (ValueError, RuntimeError):
            return None

    boundaries = [start_in, start_ex, end_in, end_ex]

    if not any(boundaries):
        return None

    try:
        if start_in and not compare_versions(
            upstream_version, start_in, "ge"
        ):
            return False

        if start_ex and not compare_versions(
            upstream_version, start_ex, "gt"
        ):
            return False

        if end_in and not compare_versions(
            upstream_version, end_in, "le"
        ):
            return False

        if end_ex and not compare_versions(
            upstream_version, end_ex, "lt"
        ):
            return False

    except (ValueError, RuntimeError):
        return None

    return True


if __name__ == "__main__":
    tests = [
        (
            "Chrome upper boundary",
            "156.0.8078.129-1",
            {
                "vulnerable": True,
                "version_end_excluding": "157.0.8103.50"
            }
        ),
        (
            "Sudo exact version",
            "1.9.17p2-12",
            {
                "vulnerable": True,
                "version": "1.9.17"
            }
        ),
        (
            "OpenSSL old affected range",
            "3.6.5-2",
            {
                "vulnerable": True,
                "version_start_including": "1.0.1",
                "version_end_excluding": "1.0.1g"
            }
        ),
        (
            "No version information",
            "3.6.5-2",
            {
                "vulnerable": True
            }
        )
    ]

    for label, installed, cpe in tests:
        print(label + ":", is_version_affected(installed, cpe))
