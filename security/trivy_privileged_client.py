"""Fixed, fail-closed client for the privileged Trivy systemd handoff.

The corresponding systemd unit and root-owned handoff directory are installed
separately by an administrator. This client never accepts service names,
arguments, paths, or commands from callers.
"""

import hashlib
import json
import os
import fcntl
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


SYSTEMCTL = "/usr/bin/systemctl"
SERVICE_NAME = "eaglewatch-trivy-scan.service"
HANDOFF_DIR = Path("/var/lib/eaglewatch-trivy")
STATUS_NAME = "scan_status.json"
RAW_NAME = "raw_scan.json"
REQUEST_NAME = "scan_request.json"
SERVICE_TIMEOUT_SECONDS = 660
STATUS_MAX_BYTES = 1024 * 1024
RAW_MAX_BYTES = 256 * 1024 * 1024
CLOCK_SKEW_SECONDS = 5


class HandoffError(RuntimeError):
    """Raised when privileged scan output cannot be trusted or is stale."""


def _read_root_owned_file(directory, name, *, expected_uid=0, max_bytes):
    if name not in {STATUS_NAME, RAW_NAME}:
        raise HandoffError("Unexpected privileged report name.")

    _validate_handoff_directory(directory, expected_uid)

    path = directory / name
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise HandoffError("Privileged scan output is unavailable.") from error
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != expected_uid
            or info.st_mode & 0o022
            or info.st_size > max_bytes
        ):
            raise HandoffError("Privileged scan output ownership or mode is unsafe.")
        chunks = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > max_bytes:
            raise HandoffError("Privileged scan output exceeds the size limit.")
        return content
    finally:
        os.close(descriptor)


def _validate_handoff_directory(directory, expected_uid):
    try:
        info = Path(directory).lstat()
    except OSError as error:
        raise HandoffError("Privileged scan handoff is unavailable.") from error
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid
            or info.st_mode & 0o022):
        raise HandoffError("Privileged scan handoff directory is not trusted.")


def _load_status(directory, expected_uid):
    try:
        return json.loads(_read_root_owned_file(
            directory, STATUS_NAME, expected_uid=expected_uid,
            max_bytes=STATUS_MAX_BYTES,
        ))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise HandoffError("Privileged scan status is malformed.") from error


def _valid_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _read_current_handoff(requested_at, previous_scan_id=None, *,
                          directory, expected_uid, request_id,
                          assessment_run_id=None, previous_request_id=None):
    """Validate and return the fresh fixed-path raw report and service status."""
    directory = Path(directory)
    _validate_handoff_directory(directory, expected_uid)
    status = _load_status(directory, expected_uid)
    if not isinstance(status, dict) or status.get("status") != "SUCCESS":
        raise HandoffError("Privileged Trivy service did not report success.")

    scan_id = status.get("scan_id")
    if (
        not isinstance(scan_id, str)
        or not scan_id.strip()
        or scan_id == previous_scan_id
    ):
        raise HandoffError("Privileged scan status is stale.")
    if (not _valid_uuid(request_id)
            or status.get("request_id") != request_id
            or status.get("assessment_run_id") != assessment_run_id
            or request_id == previous_request_id):
        raise HandoffError("Privileged scan request identity is invalid or stale.")
    try:
        started = datetime.fromisoformat(status["started_at"].replace("Z", "+00:00"))
        completed = datetime.fromisoformat(status["completed_at"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, TypeError, ValueError) as error:
        raise HandoffError("Privileged scan timestamps are invalid.") from error
    if started.tzinfo is None or completed.tzinfo is None:
        raise HandoffError("Privileged scan timestamps must include a timezone.")

    now = datetime.now(timezone.utc)
    request_time = requested_at.astimezone(timezone.utc)
    if (
        started < request_time
        or completed < started
        or completed > now + timedelta(seconds=CLOCK_SKEW_SECONDS)
    ):
        raise HandoffError("Privileged scan timestamps do not belong to this run.")

    raw_bytes = _read_root_owned_file(
        directory, RAW_NAME, expected_uid=expected_uid, max_bytes=RAW_MAX_BYTES
    )
    expected_digest = status.get("raw_sha256")
    actual_digest = hashlib.sha256(raw_bytes).hexdigest()
    if not isinstance(expected_digest, str) or actual_digest != expected_digest:
        raise HandoffError("Privileged raw report digest does not match status.")
    try:
        raw_report = json.loads(raw_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise HandoffError("Privileged raw Trivy report is malformed.") from error
    if not isinstance(raw_report, dict):
        raise HandoffError("Privileged raw Trivy report root is invalid.")

    return {
        "status": status,
        "raw_report": raw_report,
        "raw_sha256": actual_digest,
    }


def read_current_handoff(requested_at, previous_scan_id=None, *, request_id,
                         assessment_run_id=None, previous_request_id=None):
    """Validate the configured root-owned handoff using fixed paths."""
    return _read_current_handoff(
        requested_at,
        previous_scan_id,
        directory=HANDOFF_DIR,
        expected_uid=0,
        request_id=request_id,
        assessment_run_id=assessment_run_id,
        previous_request_id=previous_request_id,
    )


def _request_current_scan(*, directory, expected_uid, runner=None,
                          assessment_run_id=None, request_id=None,
                          lock_path=None):
    """Request only the fixed oneshot unit and validate its fresh handoff."""
    directory = Path(directory)
    _validate_handoff_directory(directory, expected_uid)
    request_id = request_id or str(uuid.uuid4())
    assessment_run_id = assessment_run_id or str(uuid.uuid4())
    if not _valid_uuid(request_id) or not _valid_uuid(assessment_run_id):
        raise HandoffError("Trivy request identity is invalid.")
    lock_path = Path(lock_path or (Path(tempfile.gettempdir()) / "eaglewatch-trivy-client.lock"))
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock_fd = os.open(lock_path, flags, 0o600)
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise HandoffError("Privileged scan request lock is unsafe.")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, HandoffError) as error:
        try:
            os.close(lock_fd)
        except (OSError, UnboundLocalError):
            pass
        if isinstance(error, HandoffError):
            raise
        raise HandoffError("Another privileged scan request is active.") from error
    try:
        return _request_current_scan_locked(
            directory=directory, expected_uid=expected_uid, runner=runner,
            assessment_run_id=assessment_run_id, request_id=request_id,
        )
    finally:
        os.close(lock_fd)


def _request_current_scan_locked(*, directory, expected_uid, runner,
                                 assessment_run_id, request_id):
    previous_scan_id = None
    previous_request_id = None
    try:
        previous_status = _load_status(directory, expected_uid)
        previous_scan_id = previous_status.get("scan_id")
        previous_request_id = previous_status.get("request_id")
    except (HandoffError, AttributeError):
        # A missing/invalid previous marker cannot authorize old data. Fresh
        # status must still pass scan ID and timestamp validation below.
        pass

    requested_at = datetime.now(timezone.utc)
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=".scan_request.", suffix=".tmp", dir=directory
        )
    except OSError as error:
        raise HandoffError("Privileged scan request channel is unavailable.") from error
    request_path = directory / REQUEST_NAME
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump({"request_id": request_id,
                       "assessment_run_id": assessment_run_id}, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, request_path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    try:
        result = (runner or subprocess.run)(
            [SYSTEMCTL, "start", "--wait", SERVICE_NAME],
            capture_output=True,
            text=True,
            timeout=SERVICE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise HandoffError("Privileged Trivy service request timed out.") from error
    except OSError as error:
        raise HandoffError("Privileged Trivy service is unavailable.") from error
    if result.returncode != 0:
        raise HandoffError("Privileged Trivy service request failed.")

    return _read_current_handoff(
        requested_at,
        previous_scan_id,
        directory=directory,
        expected_uid=expected_uid,
        request_id=request_id,
        assessment_run_id=assessment_run_id,
        previous_request_id=previous_request_id,
    )


def request_current_scan(assessment_run_id=None):
    """Request the one configured privileged scan service."""
    return _request_current_scan(
        directory=HANDOFF_DIR, expected_uid=0,
        assessment_run_id=assessment_run_id,
    )
