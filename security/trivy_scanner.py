"""Optional Trivy root filesystem scanner with atomic report preservation."""

import json
import os
import platform
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from security.trivy_evidence import normalize_trivy_report
from security.trivy_privileged_client import HandoffError, request_current_scan


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
TRIVY_DIR = REPORT_DIR / "trivy"
RAW_REPORT = TRIVY_DIR / "raw_scan.json"
NORMALIZED_REPORT = REPORT_DIR / "trivy_evidence.json"
HISTORY_DIR = TRIVY_DIR / "history"
VERSION_TIMEOUT_SECONDS = 10


def read_host_os(path="/etc/os-release"):
    values = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {"ID", "NAME", "VERSION_ID"}:
                values[key] = value.strip().strip('"').strip("'")
    except OSError:
        return {}
    return {
        "id": values.get("ID"),
        "name": values.get("NAME"),
        "version_id": values.get("VERSION_ID"),
        "architecture": platform.machine(),
    }


def get_trivy_version(binary):
    """Return version text, or None when Trivy cannot report its version."""
    try:
        result = subprocess.run(
            [binary, "--version"], capture_output=True, text=True,
            timeout=VERSION_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    first_line = (result.stdout or "").splitlines()
    return first_line[0].strip() if first_line else None


def get_trivy_database_metadata(binary):
    """Read database metadata using Trivy's documented version JSON output."""
    unavailable = {
        "available": False,
        "scan_report": None,
        "version_command": None,
    }
    try:
        result = subprocess.run(
            [binary, "version", "--format", "json"],
            capture_output=True, text=True,
            timeout=VERSION_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return unavailable
    if result.returncode != 0:
        return unavailable
    try:
        output = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        return unavailable
    if not isinstance(output, dict):
        return unavailable

    version_command = {}
    for field in ("VulnerabilityDB", "JavaDB"):
        value = output.get(field)
        if isinstance(value, dict):
            version_command[field] = value
    return {
        "available": bool(version_command),
        "scan_report": None,
        "version_command": version_command or None,
    }


def _atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(data, output, indent=2)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _archive_previous_success(timestamp):
    """Retain the last successful raw/normalized pair before replacing it."""
    if not NORMALIZED_REPORT.is_file():
        return
    try:
        with NORMALIZED_REPORT.open(encoding="utf-8") as source:
            previous = json.load(source)
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(previous, dict) or previous.get("scan_status") != "SUCCESS":
        return

    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    stamp = timestamp.strftime("%Y%m%dT%H%M%S%fZ")
    unique = uuid.uuid4().hex
    for source_path, name in (
        (RAW_REPORT, "raw_scan"),
        (NORMALIZED_REPORT, "trivy_evidence"),
    ):
        if not source_path.is_file():
            continue
        destination = HISTORY_DIR / f"{name}_{stamp}_{unique}.json"
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{name}.", suffix=".tmp", dir=HISTORY_DIR
        )
        try:
            with os.fdopen(descriptor, "wb") as output, source_path.open("rb") as source:
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, destination)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def _failure(status, message, binary=None, version=None):
    return {
        "name": "Trivy vulnerability scan",
        "module": "security.trivy_scanner",
        "status": status,
        "message": message,
        "available": bool(binary),
        "scanner_version": version,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def run_scan(assessment_run_id=None):
    """Normalize only a fresh, root-owned privileged scan handoff.

    The application never runs Trivy directly or writes the privileged raw
    scan output.
    """
    try:
        handoff = request_current_scan(assessment_run_id)
        status = handoff["status"]
        raw = handoff["raw_report"]
        version = status.get("scanner_version")
        if not isinstance(version, str) or not version.strip():
            raise HandoffError("Privileged status has no scanner version.")
        scanned_at = status["completed_at"]
        scanned_datetime = datetime.fromisoformat(scanned_at.replace("Z", "+00:00"))
        metadata = status.get("database_metadata")
        if not isinstance(metadata, dict):
            metadata = {
                "available": False,
                "scan_report": None,
                "version_command": None,
            }
        normalized = normalize_trivy_report(
            raw,
            host_os=read_host_os(),
            scanner_version=version,
            scanned_at=scanned_at,
            database_metadata=metadata,
        )
        normalized["scan_id"] = status["scan_id"]
        normalized["request_id"] = status["request_id"]
        normalized["assessment_run_id"] = status["assessment_run_id"]
        normalized["raw_sha256"] = handoff["raw_sha256"]
        _archive_previous_success(scanned_datetime)
        _atomic_json(NORMALIZED_REPORT, normalized)
        return {
            "name": "Trivy vulnerability scan",
            "module": "security.trivy_scanner",
            "status": "SUCCESS",
            "message": "Privileged Trivy scan was validated and normalized.",
            "available": True,
            "scanner_version": version,
            "checked_at": scanned_at,
            "last_successful_scan": scanned_at,
            "scan_id": status["scan_id"],
            "request_id": status["request_id"],
            "assessment_run_id": status["assessment_run_id"],
            "raw_sha256": handoff["raw_sha256"],
            "finding_count": normalized["finding_count"],
            "database_metadata": normalized["database_metadata"],
        }
    except (HandoffError, KeyError, TypeError, ValueError, OSError) as error:
        return _failure("FAILED", f"Privileged Trivy scan unavailable ({type(error).__name__}).")


def main():
    result = run_scan()
    print(json.dumps(result))
    return 0 if result["status"] == "SUCCESS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
