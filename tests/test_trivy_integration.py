import json
import hashlib
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from security import risk_engine
from security import trivy_scanner
from security import trivy_privileged_client
from dashboard.app import get_dashboard_data
from security.trivy_evidence import (
    correlate_finding,
    correlate_findings,
    normalize_trivy_report,
)


FIXTURE = Path(__file__).parent / "fixtures" / "trivy_sample.json"
TEST_REQUEST_ID = "11111111-1111-4111-8111-111111111111"
TEST_RUN_ID = "22222222-2222-4222-8222-222222222222"


def sample_report():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class TrivyEvidenceTests(unittest.TestCase):
    def test_normalizes_vulnerability_fields_and_provenance(self):
        report = normalize_trivy_report(
            sample_report(), {"id": "kali", "name": "Kali", "version_id": "2026.4"},
            "Trivy 0.77.0", "2026-01-02T00:00:00+00:00",
        )
        self.assertEqual(report["finding_count"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["vulnerability_id"], "CVE-2099-1234")
        self.assertEqual(finding["package_name"], "openssl")
        self.assertEqual(finding["installed_version"], "1.0-1")
        self.assertEqual(finding["fixed_version"], "1.0-2")
        self.assertEqual(finding["scanner_version"], "Trivy 0.77.0")
        self.assertEqual(
            report["database_metadata"]["scan_report"]["UpdatedAt"],
            "2026-01-01T00:00:00Z",
        )

    def test_missing_database_metadata_is_explicitly_unavailable(self):
        report = normalize_trivy_report({"Results": []})
        self.assertEqual(
            report["database_metadata"],
            {"available": False, "scan_report": None, "version_command": None},
        )

    def test_invalid_and_incomplete_json_rejected(self):
        with self.assertRaises(ValueError):
            normalize_trivy_report([])
        with self.assertRaises(ValueError):
            normalize_trivy_report({"Metadata": {}})

    def test_malformed_nested_result_entries_are_rejected(self):
        malformed_reports = [
            {"Results": [None]},
            {"Results": [{"Target": "/", "Vulnerabilities": []}]},
            {"Results": [{"Type": "debian", "Vulnerabilities": []}]},
            {"Results": [{"Type": "debian", "Class": "os-pkgs", "Vulnerabilities": []}]},
            {"Results": [{"Type": "debian", "Target": "/", "Vulnerabilities": "bad"}]},
            {"Results": [{"Type": "debian", "Target": "/", "Vulnerabilities": [None]}]},
        ]
        for raw in malformed_reports:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                normalize_trivy_report(raw)

    def test_missing_required_vulnerability_identity_fields_are_rejected(self):
        valid = {
            "VulnerabilityID": "CVE-2099-1",
            "PkgName": "pkg",
            "InstalledVersion": "1.0",
        }
        for missing in valid:
            vulnerability = dict(valid)
            del vulnerability[missing]
            raw = {"Results": [{
                "Type": "debian", "Class": "os-pkgs", "Target": "/",
                "Vulnerabilities": [vulnerability],
            }]}
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                normalize_trivy_report(raw)

    def test_vulnerability_entries_with_invalid_optional_types_are_rejected(self):
        raw = sample_report()
        raw["Results"][0]["Vulnerabilities"][0]["References"] = "not-a-list"
        with self.assertRaises(ValueError):
            normalize_trivy_report(raw)

    def test_successful_empty_scan_is_not_a_security_verdict(self):
        report = normalize_trivy_report({"Results": []})
        self.assertEqual(report["scan_status"], "SUCCESS")
        self.assertEqual(report["finding_count"], 0)
        self.assertIn("not proof", report["note"])

    def test_structurally_valid_empty_vulnerability_list_is_successful(self):
        report = normalize_trivy_report({"Results": [{
            "Type": "debian", "Class": "os-pkgs", "Target": "/",
            "Vulnerabilities": [],
        }]})
        self.assertEqual(report["scan_status"], "SUCCESS")
        self.assertEqual(report["finding_count"], 0)

    def test_missing_optional_fields_are_not_invented(self):
        report = normalize_trivy_report({"Results": [{
            "Type": "debian",
            "Class": "os-pkgs",
            "Target": "/",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2099-1",
                "PkgName": "pkg",
                "InstalledVersion": "1.0",
            }],
        }]})
        finding = report["findings"][0]
        self.assertIsNone(finding["fixed_version"])
        self.assertIsNone(finding["severity"])
        self.assertIsNone(finding["primary_url"])
        self.assertIsNone(finding["package_source"])

    def test_package_source_uses_purl_or_package_path_never_target(self):
        purl_report = normalize_trivy_report(sample_report())
        self.assertEqual(
            purl_report["findings"][0]["package_source"],
            "pkg:deb/debian/openssl@1.0-1",
        )

        path_report = sample_report()
        vulnerability = path_report["Results"][0]["Vulnerabilities"][0]
        del vulnerability["PkgIdentifier"]
        vulnerability["PkgPath"] = "/var/lib/dpkg/status"
        self.assertEqual(
            normalize_trivy_report(path_report)["findings"][0]["package_source"],
            "/var/lib/dpkg/status",
        )

        target_only = sample_report()
        vulnerability = target_only["Results"][0]["Vulnerabilities"][0]
        del vulnerability["PkgIdentifier"]
        self.assertIsNone(
            normalize_trivy_report(target_only)["findings"][0]["package_source"]
        )

    def test_duplicate_findings_are_deduplicated(self):
        raw = sample_report()
        raw["Results"].append(raw["Results"][0])
        self.assertEqual(normalize_trivy_report(raw)["finding_count"], 1)

    def test_exact_package_cve_version_and_kali_context_correlate(self):
        finding = normalize_trivy_report(
            sample_report(), {"id": "kali"}
        )["findings"][0]
        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        self.assertEqual(
            correlate_finding(finding, candidate)["status"],
            "POTENTIALLY_AFFECTED",
        )

    def test_name_only_or_mismatched_package_is_unresolved(self):
        finding = normalize_trivy_report(sample_report(), {"id": "kali"})["findings"][0]
        candidate = {
            "package": "different", "source_package": "different",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        self.assertEqual(correlate_finding(finding, candidate)["status"], "UNRESOLVED")

    def test_finding_matches_inventory_without_candidate_as_unmatched(self):
        finding = normalize_trivy_report(sample_report(), {"id": "kali"})["findings"][0]
        collections = correlate_findings(
            [finding],
            [{"name": "openssl", "source_package": "openssl", "version": "1.0-1", "architecture": "amd64"}],
            [],
        )
        self.assertEqual(len(collections["unmatched"]), 1)
        self.assertEqual(collections["unmatched"][0]["status"], "UNMATCHED")
        self.assertEqual(collections["unmatched"][0]["inventory_matches"][0]["architecture"], "amd64")
        self.assertFalse(collections["correlated"])

    def test_correlated_conflicting_unresolved_and_duplicate_collections(self):
        finding = normalize_trivy_report(sample_report(), {"id": "kali"})["findings"][0]
        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        inventory = [{"name": "openssl", "version": "1.0-1"}]
        correlated = correlate_findings([finding, finding], inventory, [candidate])
        self.assertEqual(len(correlated["correlated"]), 1)

        conflict_finding = dict(finding, fixed_version="1.0-0")
        conflicting = correlate_findings([conflict_finding], inventory, [candidate])
        self.assertEqual(conflicting["conflicting"][0]["status"], "CONFLICTING")

        unresolved_finding = dict(finding, os_id=None)
        unresolved = correlate_findings([unresolved_finding], inventory, [])
        self.assertEqual(unresolved["unresolved"][0]["status"], "UNRESOLVED")

    def test_fixed_version_disagreement_is_preserved(self):
        finding = normalize_trivy_report(sample_report(), {"id": "kali"})["findings"][0]
        finding["fixed_version"] = "1.0-0"
        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        self.assertEqual(correlate_finding(finding, candidate)["status"], "CONFLICTING")

    def test_nvd_disagreement_is_retained_alongside_trivy_evidence(self):
        from security.trivy_evidence import correlate_finding

        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        report = normalize_trivy_report(sample_report(), {"id": "kali"})
        assessment = risk_engine.assess_candidate(
            candidate, {"CVE-2099-1234": {"configurations": []}}, {}, {}, report
        )
        assessment["nvd_version_assessment"] = "OUTSIDE_LISTED_RANGES"
        assessment["trivy_evidence"] = [
            correlate_finding(report["findings"][0], candidate)
        ]
        self.assertEqual(assessment["nvd_version_assessment"], "OUTSIDE_LISTED_RANGES")
        self.assertEqual(assessment["trivy_evidence"][0]["status"], "POTENTIALLY_AFFECTED")
        self.assertFalse(assessment["confirmed_vulnerable"])

    @patch("security.debian_version.subprocess.run", side_effect=FileNotFoundError)
    def test_unavailable_version_comparison_stays_unresolved(self, run):
        finding = normalize_trivy_report(sample_report(), {"id": "kali"})["findings"][0]
        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        self.assertEqual(correlate_finding(finding, candidate)["status"], "UNRESOLVED")

    @patch("security.debian_version.subprocess.run", side_effect=FileNotFoundError)
    def test_trivy_comparison_failure_stays_unknown_in_complete_assessment(self, run):
        candidate = {
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1.0-1", "cve_id": "CVE-2099-1234",
        }
        trivy_report = normalize_trivy_report(sample_report(), {"id": "kali"})
        assessment = risk_engine.assess_candidate(
            candidate, {"CVE-2099-1234": {"configurations": []}}, {}, {}, trivy_report
        )
        self.assertEqual(assessment["overall_assessment"], "UNKNOWN")
        self.assertEqual(assessment["trivy_evidence"][0]["status"], "UNRESOLVED")
        self.assertFalse(assessment["confirmed_vulnerable"])


class PrivilegedHandoffTests(unittest.TestCase):
    def write_handoff(self, directory, *, scan_id="scan-2", request_id=TEST_REQUEST_ID,
                      assessment_run_id=TEST_RUN_ID, raw=None,
                      started_at=None, completed_at=None, status="SUCCESS",
                      digest=None):
        raw = sample_report() if raw is None else raw
        raw_bytes = json.dumps(raw).encode("utf-8")
        now = datetime.now(timezone.utc)
        started_at = started_at or now.isoformat()
        completed_at = completed_at or now.isoformat()
        status_record = {
            "status": status,
            "scan_id": scan_id,
            "request_id": request_id,
            "assessment_run_id": assessment_run_id,
            "started_at": started_at,
            "completed_at": completed_at,
            "scanner_version": "Version: 0.77.0",
            "database_metadata": {"available": False, "scan_report": None,
                                  "version_command": None},
            "raw_sha256": digest or hashlib.sha256(raw_bytes).hexdigest(),
        }
        status_path = directory / trivy_privileged_client.STATUS_NAME
        raw_path = directory / trivy_privileged_client.RAW_NAME
        status_path.write_text(json.dumps(status_record), encoding="utf-8")
        raw_path.write_bytes(raw_bytes)
        status_path.chmod(0o600)
        raw_path.chmod(0o600)
        return status_record

    def test_valid_root_owned_handoff_is_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            status = self.write_handoff(directory)
            handoff = trivy_privileged_client._read_current_handoff(
                datetime.now(timezone.utc) - timedelta(seconds=2),
                "scan-1", directory=directory, expected_uid=os.getuid(),
                request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
            )
        self.assertEqual(handoff["status"]["scan_id"], status["scan_id"])
        self.assertEqual(handoff["raw_report"]["ArtifactType"], "filesystem")

    def test_stale_scan_id_and_timestamp_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            old = datetime.now(timezone.utc) - timedelta(hours=1)
            self.write_handoff(directory, scan_id="already-used",
                               started_at=old.isoformat(), completed_at=old.isoformat())
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc), "already-used",
                    directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_old_success_timestamp_is_rejected_even_with_new_scan_id(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            old = datetime.now(timezone.utc) - timedelta(hours=1)
            self.write_handoff(directory, scan_id="new-id-but-old-time",
                               started_at=old.isoformat(), completed_at=old.isoformat())
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc), "previous-id",
                    directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_digest_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory, digest="0" * 64)
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_wrong_owner_and_group_writable_report_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory)
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid() + 1,
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )
            (directory / trivy_privileged_client.RAW_NAME).chmod(0o666)
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_symlink_and_malformed_raw_report_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory)
            raw_path = directory / trivy_privileged_client.RAW_NAME
            raw_path.unlink()
            raw_path.symlink_to(directory / trivy_privileged_client.STATUS_NAME)
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

            raw_path.unlink()
            raw_path.write_text("{broken", encoding="utf-8")
            status = json.loads((directory / trivy_privileged_client.STATUS_NAME).read_text())
            status["raw_sha256"] = hashlib.sha256(b"{broken").hexdigest()
            (directory / trivy_privileged_client.STATUS_NAME).write_text(json.dumps(status))
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_failed_service_status_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory, status="FAILED")
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_mismatched_and_replayed_request_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory)
            for request_id, previous_id in (
                ("33333333-3333-4333-8333-333333333333", None),
                (TEST_REQUEST_ID, TEST_REQUEST_ID),
            ):
                with self.subTest(request_id=request_id), self.assertRaises(trivy_privileged_client.HandoffError):
                    trivy_privileged_client._read_current_handoff(
                        datetime.now(timezone.utc) - timedelta(seconds=2),
                        directory=directory, expected_uid=os.getuid(),
                        request_id=request_id, assessment_run_id=TEST_RUN_ID,
                        previous_request_id=previous_id,
                    )

    def test_missing_or_malformed_request_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory)
            for request_id in (None, "not-a-uuid"):
                with self.subTest(request_id=request_id), self.assertRaises(trivy_privileged_client.HandoffError):
                    trivy_privileged_client._read_current_handoff(
                        datetime.now(timezone.utc) - timedelta(seconds=2),
                        directory=directory, expected_uid=os.getuid(),
                        request_id=request_id, assessment_run_id=TEST_RUN_ID,
                    )

    def test_simultaneous_client_request_is_rejected_by_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            lock = directory / "lock"
            fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with self.assertRaises(trivy_privileged_client.HandoffError):
                    trivy_privileged_client._request_current_scan(
                        directory=directory, expected_uid=os.getuid(), lock_path=lock,
                        request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                    )
            finally:
                os.close(fd)

    def test_client_requests_only_fixed_service_and_accepts_fresh_result(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory, scan_id="scan-old", request_id="33333333-3333-4333-8333-333333333333")

            def complete_service(command, **kwargs):
                request = json.loads((directory / trivy_privileged_client.REQUEST_NAME).read_text())
                status = self.write_handoff(directory, scan_id="scan-new", request_id=request["request_id"], assessment_run_id=request["assessment_run_id"])
                status.update(request)
                (directory / trivy_privileged_client.STATUS_NAME).write_text(json.dumps(status))
                return subprocess.CompletedProcess(command, 0, "", "")

            with patch(
                "security.trivy_privileged_client.subprocess.run",
                side_effect=complete_service,
            ) as run:
                handoff = trivy_privileged_client._request_current_scan(
                    directory=directory, expected_uid=os.getuid(),
                    assessment_run_id=TEST_RUN_ID, request_id=TEST_REQUEST_ID,
                    lock_path=directory / "lock",
                )
            self.assertEqual(handoff["status"]["scan_id"], "scan-new")
            self.assertEqual(run.call_args.args[0], [
                "/usr/bin/systemctl", "start", "--wait",
                "eaglewatch-trivy-scan.service",
            ])
            self.assertEqual(
                run.call_args.kwargs["timeout"],
                trivy_privileged_client.SERVICE_TIMEOUT_SECONDS,
            )

    def test_group_writable_handoff_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_handoff(directory)
            directory.chmod(0o770)
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client._read_current_handoff(
                    datetime.now(timezone.utc) - timedelta(seconds=2),
                    "scan-1", directory=directory, expected_uid=os.getuid(),
                    request_id=TEST_REQUEST_ID, assessment_run_id=TEST_RUN_ID,
                )

    def test_service_timeout_and_error_fail_closed(self):
        with patch(
            "security.trivy_privileged_client.subprocess.run",
            side_effect=subprocess.TimeoutExpired("systemctl", 1),
        ):
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client.request_current_scan()
        with patch(
            "security.trivy_privileged_client.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, "", "denied"),
        ):
            with self.assertRaises(trivy_privileged_client.HandoffError):
                trivy_privileged_client.request_current_scan()


class TrivyScannerTests(unittest.TestCase):
    def test_privileged_service_failure_fails_closed(self):
        with patch(
            "security.trivy_scanner.request_current_scan",
            side_effect=trivy_privileged_client.HandoffError("service absent"),
        ):
            result = trivy_scanner.run_scan()
        self.assertEqual(result["status"], "FAILED")

    @patch("security.trivy_scanner.subprocess.run")
    def test_trivy_installed_version_is_checked(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "Version: 0.77.0\n", "")
        self.assertEqual(trivy_scanner.get_trivy_version("trivy"), "Version: 0.77.0")

    @patch("security.trivy_scanner.subprocess.run")
    def test_database_metadata_uses_documented_json_version_command(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0,
            json.dumps({"Version": "0.77.0", "VulnerabilityDB": {
                "Version": 2, "UpdatedAt": "2026-01-01T00:00:00Z",
            }}),
            "",
        )
        metadata = trivy_scanner.get_trivy_database_metadata("trivy")
        self.assertEqual(run.call_args.args[0], ["trivy", "version", "--format", "json"])
        self.assertTrue(metadata["available"])
        self.assertEqual(metadata["version_command"]["VulnerabilityDB"]["Version"], 2)

    def test_valid_privileged_handoff_writes_normalized_report_only(self):
        raw_fixture = sample_report()
        scanned_at = datetime.now(timezone.utc).isoformat()
        status = {
            "status": "SUCCESS", "scan_id": "scan-current",
            "request_id": TEST_REQUEST_ID, "assessment_run_id": TEST_RUN_ID,
            "raw_sha256": "a" * 64,
            "started_at": scanned_at, "completed_at": scanned_at,
            "scanner_version": "Version: 0.77.0",
            "database_metadata": {"available": True, "scan_report": None,
                                  "version_command": {"VulnerabilityDB": {"Version": 2}}},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trivy_dir = root / "trivy"
            raw_path = trivy_dir / "raw_scan.json"
            normalized_path = root / "trivy_evidence.json"
            trivy_dir.mkdir()
            raw_path.write_text('{"historical":"raw"}', encoding="utf-8")
            normalized_path.write_text('{"scan_status":"SUCCESS","old":true}', encoding="utf-8")
            with (
                patch.multiple(
                    trivy_scanner, TRIVY_DIR=trivy_dir, RAW_REPORT=raw_path,
                    NORMALIZED_REPORT=normalized_path,
                    HISTORY_DIR=trivy_dir / "history",
                ),
                patch("security.trivy_scanner.request_current_scan", return_value={
                    "status": status, "raw_report": raw_fixture,
                    "raw_sha256": "a" * 64,
                }),
                patch("security.trivy_scanner.read_host_os", return_value={"id": "kali"}),
            ):
                result = trivy_scanner.run_scan()
            self.assertEqual(result["status"], "SUCCESS")
            self.assertEqual(json.loads(raw_path.read_text()), {"historical": "raw"})
            normalized = json.loads(normalized_path.read_text())
            self.assertEqual(normalized["finding_count"], 1)
            self.assertEqual(normalized["scanner_version"], "Version: 0.77.0")
            self.assertEqual(normalized["scan_id"], "scan-current")
            self.assertEqual(normalized["request_id"], TEST_REQUEST_ID)
            self.assertEqual(normalized["assessment_run_id"], TEST_RUN_ID)
            self.assertEqual(normalized["raw_sha256"], "a" * 64)
            self.assertEqual(
                normalized["database_metadata"]["version_command"]["VulnerabilityDB"]["Version"],
                2,
            )
            archived_raw = list((trivy_dir / "history").glob("raw_scan_*.json"))
            archived_normalized = list((trivy_dir / "history").glob("trivy_evidence_*.json"))
            self.assertEqual(len(archived_raw), 1)
            self.assertEqual(len(archived_normalized), 1)
            self.assertEqual(json.loads(archived_raw[0].read_text()), {"historical": "raw"})
            self.assertTrue(json.loads(archived_normalized[0].read_text())["old"])

    def test_malformed_privileged_report_does_not_replace_last_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trivy_dir = root / "trivy"
            trivy_dir.mkdir()
            raw_path = trivy_dir / "raw_scan.json"
            normalized_path = root / "trivy_evidence.json"
            raw_path.write_text('{"old":true}', encoding="utf-8")
            normalized_path.write_text('{"scan_status":"SUCCESS"}', encoding="utf-8")

            status = {
                "status": "SUCCESS", "scan_id": "scan-current",
                "request_id": TEST_REQUEST_ID, "assessment_run_id": TEST_RUN_ID,
                "started_at": "2026-01-01T00:00:00+00:00",
                "completed_at": "2026-01-01T00:00:01+00:00",
                "scanner_version": "Trivy test",
            }
            with (
                patch.multiple(
                    trivy_scanner, TRIVY_DIR=trivy_dir, RAW_REPORT=raw_path,
                    NORMALIZED_REPORT=normalized_path,
                ),
                patch("security.trivy_scanner.request_current_scan", return_value={
                    "status": status, "raw_report": "invalid-root",
                    "raw_sha256": hashlib.sha256(b"bad").hexdigest(),
                }),
            ):
                result = trivy_scanner.run_scan()
            self.assertEqual(result["status"], "FAILED")
            self.assertEqual(raw_path.read_text(encoding="utf-8"), '{"old":true}')
            self.assertEqual(json.loads(normalized_path.read_text())["scan_status"], "SUCCESS")

    def test_timeout_preserves_previous_successful_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_path = root / "trivy" / "raw_scan.json"
            normalized_path = root / "trivy_evidence.json"
            raw_path.parent.mkdir()
            raw_path.write_text('{"old":"raw"}', encoding="utf-8")
            normalized_path.write_text('{"old":"normalized"}', encoding="utf-8")
            with (
                patch.multiple(
                    trivy_scanner, TRIVY_DIR=raw_path.parent,
                    RAW_REPORT=raw_path, NORMALIZED_REPORT=normalized_path,
                ),
                patch("security.trivy_scanner.request_current_scan",
                      side_effect=trivy_privileged_client.HandoffError("service timeout")),
            ):
                result = trivy_scanner.run_scan()
            self.assertEqual(result["status"], "FAILED")
            self.assertEqual(raw_path.read_text(encoding="utf-8"), '{"old":"raw"}')
            self.assertEqual(normalized_path.read_text(encoding="utf-8"), '{"old":"normalized"}')

    def test_database_failure_is_not_a_clean_scan_and_preserves_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_path = root / "trivy" / "raw_scan.json"
            normalized_path = root / "trivy_evidence.json"
            raw_path.parent.mkdir()
            raw_path.write_text('{"old":true}', encoding="utf-8")
            normalized_path.write_text('{"scan_status":"SUCCESS"}', encoding="utf-8")
            with (
                patch.multiple(
                    trivy_scanner, TRIVY_DIR=raw_path.parent,
                    RAW_REPORT=raw_path, NORMALIZED_REPORT=normalized_path,
                ),
                patch("security.trivy_scanner.request_current_scan",
                      side_effect=trivy_privileged_client.HandoffError("service failed")),
            ):
                result = trivy_scanner.run_scan()
            self.assertEqual(result["status"], "FAILED")
            self.assertEqual(json.loads(normalized_path.read_text())["scan_status"], "SUCCESS")

    def test_execution_failure_is_not_a_clean_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                patch("security.trivy_scanner.request_current_scan",
                      side_effect=trivy_privileged_client.HandoffError("service failed")),
            ):
                result = trivy_scanner.run_scan()
        self.assertEqual(result["status"], "FAILED")
        self.assertNotEqual(result["status"], "SUCCESS")

    def test_pipeline_succeeds_when_optional_trivy_unavailable(self):
        from intelligence import auto_update

        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(auto_update, "REPORTS_DIR", Path(directory)),
                patch.object(auto_update, "run_collectors", return_value=[{"status": "SUCCESS"}] * len(auto_update.COLLECTORS)),
                patch.object(auto_update, "run_pipeline", return_value=[{"status": "SUCCESS"}] * len(auto_update.PIPELINE)),
                patch.object(auto_update, "run_news_update", return_value=[]),
                patch.object(auto_update, "run_trivy_scanner", return_value={"status": "UNAVAILABLE", "available": False}),
            ):
                summary = auto_update.update_all()
        self.assertEqual(summary["overall_status"], "SUCCESS")
        self.assertEqual(summary["scanners"]["trivy"]["status"], "UNAVAILABLE")

    def test_dashboard_separates_all_trivy_evidence_groups(self):
        from dashboard import app as dashboard_module

        reports = {
            "trivy_evidence.json": {"scan_status": "SUCCESS", "findings": [{}, {}, {}, {}]},
            "risk_report.json": {"assessments": [], "trivy_evidence": {"counts": {
                "correlated": 1, "unmatched": 1, "conflicting": 1, "unresolved": 1,
            }}},
            "intelligence_update_status.json": {"scanners": {"trivy": {"status": "SUCCESS"}}},
        }
        with patch(
            "dashboard.app.load_json",
            side_effect=lambda name, default=None: reports.get(name, {}),
        ):
            data = get_dashboard_data()
        self.assertEqual(data["trivy_findings"], 4)
        self.assertEqual(data["trivy_correlated"], 1)
        self.assertEqual(data["trivy_unmatched"], 1)
        self.assertEqual(data["trivy_conflicting"], 1)
        self.assertEqual(data["trivy_unresolved"], 1)

    def test_dashboard_labels_retained_findings_as_historical_after_failure(self):
        reports = {
            "trivy_evidence.json": {
                "scan_status": "SUCCESS", "scanned_at": "2026-01-01T00:00:00Z",
                "findings": [{"vulnerability_id": "CVE-2099-1"}],
            },
            "risk_report.json": {"assessments": [], "trivy_evidence": {"counts": {}}},
            "intelligence_update_status.json": {
                "scanners": {"trivy": {"status": "FAILED"}},
            },
        }
        with patch(
            "dashboard.app.load_json",
            side_effect=lambda name, default=None: reports.get(name, {}),
        ):
            data = get_dashboard_data()
        self.assertEqual(data["trivy_status"], "FAILED")
        self.assertEqual(data["trivy_findings"], 1)
        self.assertEqual(
            data["trivy_findings_label"],
            "Historical findings from last successful scan",
        )
        self.assertEqual(data["trivy_last_successful_scan"], "2026-01-01T00:00:00Z")

    def test_dashboard_labels_findings_current_only_when_status_matches_report(self):
        reports = {
            "trivy_evidence.json": {
                "scan_status": "SUCCESS", "scanned_at": "2026-01-01T00:00:00Z",
                "findings": [],
            },
            "risk_report.json": {"assessments": [], "trivy_evidence": {"counts": {}}},
            "intelligence_update_status.json": {
                "scanners": {"trivy": {
                    "status": "SUCCESS", "last_successful_scan": "2026-01-01T00:00:00Z",
                }},
            },
        }
        with patch(
            "dashboard.app.load_json",
            side_effect=lambda name, default=None: reports.get(name, {}),
        ):
            data = get_dashboard_data()
        self.assertEqual(
            data["trivy_findings_label"],
            "Findings from current successful scan",
        )

    def test_current_trivy_report_requires_exact_run_authorization(self):
        import os

        with tempfile.TemporaryDirectory() as directory:
            report_dir = Path(directory)
            timestamp = "2026-01-01T00:00:00Z"
            (report_dir / "trivy_evidence.json").write_text(json.dumps({
                "scan_status": "SUCCESS", "scanned_at": timestamp, "findings": [],
                "request_id": TEST_REQUEST_ID, "assessment_run_id": TEST_RUN_ID,
                "raw_sha256": "a" * 64,
            }), encoding="utf-8")
            (report_dir / "trivy_scan_status.json").write_text(json.dumps({
                "status": "SUCCESS", "last_successful_scan": timestamp,
                "request_id": TEST_REQUEST_ID, "assessment_run_id": TEST_RUN_ID,
                "raw_sha256": "a" * 64,
            }), encoding="utf-8")
            with patch.object(risk_engine, "REPORT_DIR", report_dir):
                for authorization in (None, "yes", "0", "true"):
                    with self.subTest(authorization=authorization):
                        with patch.dict("os.environ", {}, clear=True):
                            if authorization is not None:
                                os.environ["EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN"] = authorization
                            self.assertIsNone(risk_engine.load_current_trivy_report())
                with patch.dict("os.environ", {
                    "EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN": "1",
                    "EAGLEWATCH_ASSESSMENT_RUN_ID": TEST_RUN_ID,
                    "EAGLEWATCH_TRIVY_REQUEST_ID": TEST_REQUEST_ID,
                }, clear=True):
                    self.assertIsNotNone(risk_engine.load_current_trivy_report())

                with patch.dict("os.environ", {
                    "EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN": "1",
                    "EAGLEWATCH_ASSESSMENT_RUN_ID": "33333333-3333-4333-8333-333333333333",
                    "EAGLEWATCH_TRIVY_REQUEST_ID": TEST_REQUEST_ID,
                }, clear=True):
                    self.assertIsNone(risk_engine.load_current_trivy_report())

    def test_marker_write_failure_disables_old_successful_evidence(self):
        from intelligence import auto_update

        with tempfile.TemporaryDirectory() as directory:
            report_dir = Path(directory)
            timestamp = "2026-01-01T00:00:00+00:00"
            old_status = {
                "status": "SUCCESS", "last_successful_scan": timestamp,
            }
            old_report = {
                "scan_status": "SUCCESS", "scanned_at": timestamp,
                "findings": [{"vulnerability_id": "CVE-2099-1"}],
            }
            (report_dir / "trivy_scan_status.json").write_text(
                json.dumps(old_status), encoding="utf-8"
            )
            (report_dir / "trivy_evidence.json").write_text(
                json.dumps(old_report), encoding="utf-8"
            )
            previous_gate = auto_update.TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED
            try:
                with (
                    patch.object(auto_update, "REPORTS_DIR", report_dir),
                    patch(
                        "security.trivy_scanner.run_scan",
                        return_value={
                            "status": "SUCCESS",
                            "last_successful_scan": "2026-01-02T00:00:00+00:00",
                        },
                    ),
                    patch("intelligence.auto_update.os.replace", side_effect=OSError("read-only")),
                ):
                    result = auto_update.run_trivy_scanner()
                    self.assertEqual(result["status"], "FAILED")
                    self.assertFalse(auto_update.TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED)
                    self.assertEqual(
                        json.loads((report_dir / "trivy_scan_status.json").read_text()),
                        old_status,
                    )
                    self.assertEqual(
                        json.loads((report_dir / "trivy_evidence.json").read_text()),
                        old_report,
                    )
                    with patch("intelligence.auto_update.subprocess.run") as process_run:
                        process_run.return_value = subprocess.CompletedProcess([], 0, "", "")
                        auto_update.run_module({
                            "name": "Risk Assessment",
                            "module": "security.risk_engine",
                            "report": "risk_report.json",
                        })
                    self.assertEqual(
                        process_run.call_args.kwargs["env"][
                            "EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN"
                        ],
                        "0",
                    )
                    with (
                        patch.object(risk_engine, "REPORT_DIR", report_dir),
                        patch.dict("os.environ", {"EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN": "0"}),
                    ):
                        self.assertIsNone(risk_engine.load_current_trivy_report())
            finally:
                auto_update.TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED = previous_gate


if __name__ == "__main__":
    unittest.main()
