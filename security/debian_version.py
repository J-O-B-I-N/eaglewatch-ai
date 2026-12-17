"""Safe comparisons for Debian and Kali package version strings."""

import re
import subprocess


_OPERATORS = frozenset({"lt", "le", "eq", "ne", "ge", "gt"})
_VERSION_RE = re.compile(r"^(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~-]*(?:-[A-Za-z0-9+.~]+)?$")
_TIMEOUT_SECONDS = 10


def compare_versions(left, operator, right):
    """Return whether *left* satisfies *operator* relative to *right*.

    Raises ValueError for malformed inputs, RuntimeError when dpkg cannot
    provide a comparison. Callers should preserve an unknown assessment.
    """
    if not isinstance(operator, str) or operator not in _OPERATORS:
        raise ValueError("Unsupported Debian version comparison operator")
    for version in (left, right):
        if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
            raise ValueError("Invalid Debian package version")

    try:
        result = subprocess.run(
            ["dpkg", "--compare-versions", left, operator, right],
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError("Debian version comparison unavailable") from error

    if result.returncode in (0, 1):
        return result.returncode == 0
    raise RuntimeError(result.stderr or "dpkg version comparison failed")
