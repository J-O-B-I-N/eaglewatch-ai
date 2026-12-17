import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests

from security import ai_assessment, ai_briefing
from dashboard.app import app as dashboard_app


NOW = datetime.now(timezone.utc)
SCAN_ID = "trivy-scan-current"
REQUEST_ID = "33333333-3333-4333-8333-333333333333"
RUN_ID = "44444444-4444-4444-8444-444444444444"
RAW_DIGEST = "a" * 64


def write_json(directory, name, value):
    (Path(directory) / name).write_text(json.dumps(value), encoding="utf-8")


def current_reports(directory, now=NOW):
    stamp = now.isoformat()
    write_json(directory, "system_report.json", {
        "scan_time": stamp, "network": {"ports": [], "total_network_endpoints": 0},
        "security_analysis": {"alerts": []},
    })
    write_json(directory, "software_inventory.json", {
        "collected_at": stamp, "total_packages": 1,
        "software": [{"name": "private-hostname.example", "version": "1"}],
    })
    write_json(directory, "risk_report.json", {
        "generated_at": stamp,
        "assessments": [{
            "cve_id": "CVE-2025-12345", "package": "openssl",
            "installed_version": "3.0.1", "overall_assessment": "UNKNOWN",
            "configuration_assessment": "UNKNOWN", "confirmed_vulnerable": False,
            "hostname": "host.private.local", "username": "alice",
            "ip": "192.0.2.10", "path": "/home/alice/private",
        }],
    })
    write_json(directory, "nvd_enrichment.json", {
        "collected_at": stamp,
        "vulnerabilities": [{
            "cve_id": "CVE-2025-12345", "severity": "HIGH",
            "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2025-12345"},
                           {"url": "https://attacker.example.invalid/bad"}],
        }],
    })
    write_json(directory, "validated_evidence.json", {
        "generated_at": stamp, "results": [{
            "cve_id": "CVE-2025-12345", "package": "openssl",
            "installed_version": "3.0.1", "evidence_strength": "VERSION_RELATION_UNKNOWN",
        }],
    })
    write_json(directory, "changelog_evidence.json", {
        "generated_at": stamp, "results": [{
            "cve_id": "CVE-2025-12345", "package": "openssl",
            "evidence_status": "NO_CHANGELOG_EVIDENCE",
        }],
    })
    write_json(directory, "trivy_evidence.json", {
        "scan_status": "SUCCESS", "scanned_at": stamp,
        "scan_id": SCAN_ID, "request_id": REQUEST_ID,
        "assessment_run_id": RUN_ID, "raw_sha256": RAW_DIGEST,
        "findings": [{
            "vulnerability_id": "CVE-2025-12345", "package_name": "openssl",
            "installed_version": "3.0.1", "primary_url": "https://avd.aquasec.com/nvd/cve-2025-12345",
        }],
    })
    write_json(directory, "trivy_scan_status.json", {
        "status": "SUCCESS", "checked_at": stamp,
        "last_successful_scan": stamp, "scan_id": SCAN_ID,
        "request_id": REQUEST_ID, "assessment_run_id": RUN_ID,
        "raw_sha256": RAW_DIGEST,
    })
    write_json(directory, "intelligence_update_status.json", {
        "timestamp_utc": stamp, "overall_status": "SUCCESS",
        "pipeline": {"results": [{"module": "security.risk_engine", "status": "SUCCESS"}]},
        "scanners": {"trivy": {
            "status": "SUCCESS", "checked_at": stamp,
            "last_successful_scan": stamp,
            "scan_id": SCAN_ID, "request_id": REQUEST_ID,
            "assessment_run_id": RUN_ID, "raw_sha256": RAW_DIGEST,
        }},
        "hostname": "host.private.local", "secret": "secret-token-value",
    })


def structured_response(evidence_id="E01"):
    return json.dumps({
        "source_backed_evidence": [evidence_id],
        "ai_interpretation": ["Evidence is incomplete and needs review."],
        "conflicting_or_incomplete_evidence": [],
        "unknown_conditions": ["Exploitability is unknown."],
        "recommended_next_steps": ["Review the cited upstream advisory."],
    })


class AiAssessmentTests(unittest.TestCase):
    def test_installed_versions_reject_hosts_addresses_paths_and_urls(self):
        for version in (
            "host.private.local", "192.168.1.10", "/home/kali/example",
            "https://example.com", "1https:example.com",
        ):
            with self.subTest(version=version):
                fields = ai_assessment._identity_fields({
                    "installed_version": version,
                })
                self.assertNotIn("installed_version", fields)

    def test_legitimate_debian_versions_are_preserved(self):
        versions = ("1.2.3-1", "1:2.4.1-3", "2.0~rc1-1", "1.0+dfsg-1+b2", "1.0-1kali2")
        for version in versions:
            with self.subTest(version=version):
                self.assertEqual(
                    ai_assessment._identity_fields({"installed_version": version})[
                        "installed_version"
                    ],
                    version,
                )

    def test_allowlist_sanitizes_sensitive_values_and_references(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        encoded = json.dumps(summary)
        for secret in ("host.private.local", "alice", "192.0.2.10", "/home/alice", "secret-token-value", "attacker.example.invalid"):
            self.assertNotIn(secret, encoded)
        self.assertIn("CVE-2025-12345", encoded)
        self.assertIn("openssl", encoded)
        self.assertIn("nvd.nist.gov", encoded)

    def test_missing_and_stale_reports_are_explicit_and_not_called_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory, now=NOW - timedelta(days=2))
            (Path(directory) / "trivy_evidence.json").unlink()
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertEqual(summary["report_status"]["risk_report.json"], "STALE")
        self.assertEqual(summary["report_status"]["trivy_evidence.json"], "MISSING")
        self.assertFalse(any(item["source_report"] == "risk_report.json" for item in summary["evidence"]))

    def test_latest_failed_trivy_scan_excludes_previous_successful_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            marker_path = Path(directory) / "trivy_scan_status.json"
            marker = json.loads(marker_path.read_text())
            marker["status"] = "FAILED"
            marker_path.write_text(json.dumps(marker), encoding="utf-8")
            update_path = Path(directory) / "intelligence_update_status.json"
            update = json.loads(update_path.read_text())
            update["scanners"]["trivy"] = {"status": "FAILED"}
            update_path.write_text(json.dumps(update), encoding="utf-8")
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertEqual(summary["report_status"]["trivy_evidence.json"], "HISTORICAL")
        self.assertFalse(any(item["source_report"] == "trivy_evidence.json" for item in summary["evidence"]))

    def test_trivy_requires_matching_request_run_scan_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            report_path = Path(directory) / "trivy_evidence.json"
            report = json.loads(report_path.read_text())
            report["request_id"] = "55555555-5555-4555-8555-555555555555"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertEqual(summary["report_status"]["trivy_evidence.json"], "UNVERIFIED")
        self.assertFalse(any(item["source_report"] == "trivy_evidence.json" for item in summary["evidence"]))

    def test_missing_or_stale_trivy_status_excludes_findings(self):
        for marker_state in ("MISSING", "STALE"):
            with self.subTest(marker_state=marker_state), tempfile.TemporaryDirectory() as directory:
                current_reports(directory)
                marker_path = Path(directory) / "trivy_scan_status.json"
                if marker_state == "MISSING":
                    marker_path.unlink()
                else:
                    marker = json.loads(marker_path.read_text())
                    marker["checked_at"] = (NOW - timedelta(days=2)).isoformat()
                    marker_path.write_text(json.dumps(marker), encoding="utf-8")
                summary = ai_assessment.build_evidence_summary(directory, now=NOW)
                self.assertEqual(summary["report_status"]["trivy_evidence.json"], "UNVERIFIED")
                self.assertFalse(any(
                    item["source_report"] == "trivy_evidence.json"
                    for item in summary["evidence"]
                ))

    def test_trivy_findings_are_admitted_when_all_current_statuses_match(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertEqual(summary["report_status"]["trivy_evidence.json"], "AVAILABLE")
        self.assertTrue(any(item["source_report"] == "trivy_evidence.json" for item in summary["evidence"]))

    def test_malformed_report_is_marked_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "risk_report.json").write_text("{bad json", encoding="utf-8")
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertEqual(summary["report_status"]["risk_report.json"], "INVALID")

    def test_record_and_prompt_limits_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            risk = json.loads((Path(directory) / "risk_report.json").read_text())
            risk["assessments"] = [dict(risk["assessments"][0]) for _ in range(100)]
            (Path(directory) / "risk_report.json").write_text(json.dumps(risk), encoding="utf-8")
            summary = ai_assessment.build_evidence_summary(directory, now=NOW)
        self.assertLessEqual(len(summary["evidence"]), ai_assessment.MAX_RECORDS)
        self.assertLessEqual(len(json.dumps(summary, separators=(",", ":")).encode()), ai_assessment.MAX_PROMPT_BYTES)

    def test_structured_response_rejects_unknown_citation_and_bad_shape(self):
        evidence = [{"evidence_id": "E01", "source_report": "risk_report.json", "facts": {}}]
        result = ai_assessment._validate_analysis(structured_response(), evidence)
        self.assertEqual(result["source_backed_evidence"], evidence)
        with self.assertRaises(ValueError):
            ai_assessment._validate_analysis(structured_response("E99"), evidence)
        with self.assertRaises(ValueError):
            ai_assessment._validate_analysis('{"source_backed_evidence": []}', evidence)
        extra = json.loads(structured_response())
        extra["confirmed_vulnerable"] = True
        with self.assertRaises(ValueError):
            ai_assessment._validate_analysis(json.dumps(extra), evidence)

    def test_provider_receives_only_bounded_selected_report_summary(self):
        provider = ai_briefing.Provider("gemini", "test-model", "key", "gemini", "")
        response = type("Response", (), {"status_code": 200, "json": lambda self: {}})()
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            with (
                patch.object(ai_briefing, "_configured_providers", return_value=[provider]),
                patch.object(ai_briefing, "_provider_request", return_value=response) as send,
                patch.object(ai_briefing, "_response_text", return_value=structured_response()),
                patch.object(ai_briefing, "_returned_model", return_value="test-model"),
            ):
                ai_assessment.generate_consolidated_assessment(directory, now=NOW)
        submitted = send.call_args.args[1]
        self.assertEqual(set(submitted), {"report_status", "evidence"})
        self.assertLessEqual(len(json.dumps(submitted).encode()), ai_assessment.MAX_PROMPT_BYTES)
        self.assertLessEqual(
            len((send.call_args.args[2] + json.dumps(submitted, separators=(",", ":"))).encode()),
            ai_assessment.MAX_PROMPT_BYTES,
        )
        self.assertNotIn("software", json.dumps(submitted))

    def test_provider_failure_saves_unavailable_supplementary_report(self):
        provider = ai_briefing.Provider("gemini", "test-model", "key", "gemini", "")
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            with patch.object(ai_briefing, "_configured_providers", return_value=[provider]), \
                    patch.object(ai_briefing, "_provider_request", side_effect=requests.Timeout):
                result = ai_assessment.generate_consolidated_assessment(directory, now=NOW)
            saved = json.loads((Path(directory) / "ai_assessment.json").read_text())
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertEqual(saved["status"], "UNAVAILABLE")

    def test_ai_output_cannot_replace_python_classifications(self):
        provider = ai_briefing.Provider("gemini", "test-model", "key", "gemini", "")
        response = type("Response", (), {"status_code": 200, "json": lambda self: {}})()
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            with patch.object(ai_briefing, "_configured_providers", return_value=[provider]), \
                    patch.object(ai_briefing, "_provider_request", return_value=response), \
                    patch.object(ai_briefing, "_response_text", return_value=structured_response()), \
                    patch.object(ai_briefing, "_returned_model", return_value="test-model"):
                result = ai_assessment.generate_consolidated_assessment(directory, now=NOW)
        facts = result["python_risk_classifications"][0]["facts"]
        self.assertFalse(facts["confirmed_vulnerable"])
        self.assertEqual(facts["overall_assessment"], "UNKNOWN")
        self.assertNotIn("confirmed_vulnerable", result["ai_interpretation"][0])

    def test_existing_briefing_still_uses_existing_provider_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            current_reports(directory)
            response = type("Response", (), {"status_code": 200, "json": lambda self: {}})()
            with patch.dict("os.environ", {"GEMINI_API_KEY": "test"}), \
                    patch.object(ai_briefing, "_provider_request", return_value=response), \
                    patch.object(ai_briefing, "_response_text", return_value=json.dumps({
                        "summary": "Summary", "top_observations": [], "recommended_next_steps": [],
                    })), \
                    patch.object(ai_briefing, "_returned_model", return_value="test-model"):
                briefing = ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertTrue(briefing["ai_generated"])
        self.assertEqual(briefing["summary"], "Summary")

    def test_separate_dashboard_endpoint_returns_supplementary_result(self):
        expected = {"status": "UNAVAILABLE", "report_type": "SUPPLEMENTARY_AI_ASSESSMENT"}
        with patch("dashboard.app.generate_consolidated_assessment", return_value=expected):
            response = dashboard_app.test_client().post(
                "/api/ai-assessment", json={}
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), expected)


if __name__ == "__main__":
    unittest.main()
