
import subprocess


def compare_versions(installed, boundary, operator):
    allowed = {"lt", "le", "eq", "ge", "gt"}

    if operator not in allowed:
        raise ValueError("Unsupported comparison operator")

    result = subprocess.run(
        ["dpkg", "--compare-versions",
         installed, operator, boundary],
        capture_output=True,
        text=True
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr or "Comparison failed")

    return result.returncode == 0


def is_version_affected(installed, cpe_match):
    if not cpe_match.get("vulnerable", False):
        return False

    boundaries = [
        cpe_match.get("version_start_including"),
        cpe_match.get("version_start_excluding"),
        cpe_match.get("version_end_including"),
        cpe_match.get("version_end_excluding")
    ]

    if not any(boundaries):
        return None

    start_in = cpe_match.get("version_start_including")
    start_ex = cpe_match.get("version_start_excluding")
    end_in = cpe_match.get("version_end_including")
    end_ex = cpe_match.get("version_end_excluding")

    if start_in and not compare_versions(installed, start_in, "ge"):
        return False

    if start_ex and not compare_versions(installed, start_ex, "gt"):
        return False

    if end_in and not compare_versions(installed, end_in, "le"):
        return False

    if end_ex and not compare_versions(installed, end_ex, "lt"):
        return False

    return True


if __name__ == "__main__":
    installed = "8.4.28-3"

    php_old_range = {
        "vulnerable": True,
        "version_end_excluding": "5.3.12"
    }

    php_54_range = {
        "vulnerable": True,
        "version_start_including": "5.4.0",
        "version_end_excluding": "5.4.2"
    }

    print("Installed PHP:", installed)

    print(
        "Affected by PHP below 5.3.12:",
        is_version_affected(installed, php_old_range)
    )

    print(
        "Affected by PHP 5.4.0 to below 5.4.2:",
        is_version_affected(installed, php_54_range)
    )

    print(
        "Affected range without boundaries:",
        is_version_affected(installed, {
            "vulnerable": True
        })
    )
