import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests

from dashboard.app import app as dashboard_app
from intelligence import auto_update
from security import ai_briefing
from security.assessment_status import REQUIRED_MANUAL_MODULES


NOW = datetime.now(timezone.utc)


def write_json(directory, filename, value):
    (Path(directory) / filename).write_text(
        json.dumps(value),
        encoding="utf-8",
    )


def write_current_reports(directory, now=NOW):
    timestamp = now.isoformat()
    write_json(directory, "system_report.json", {
        "scan_time": timestamp,
        "network": {
            "total_network_endpoints": 2,
            "ports": [
                {
                    "protocol": "TCP",
                    "local_address": "0.0.0.0",
                    "port": 4444,
                    "pid": 93421,
                    "process": "private_process_name",
                },
                {
                    "protocol": "TCP",
                    "local_address": "127.0.0.1",
                    "port": 9555,
                    "pid": 93422,
                    "process": "private_local_process",
                },
            ],
        },
        "process_monitoring": {
            "total_processes": 3,
            "processes": [{
                "pid": 93421,
                "name": "private_process_name",
                "username": "private_user_name",
            }],
        },
        "security_analysis": {
            "alerts": [
                {
                    "type": "HIGH_CPU",
                    "severity": "WARNING",
                    "message": "private alert details",
                    "process": "private_process_name",
                    "pid": 93421,
                },
                {
                    "type": "NETWORK_EXPOSURE",
                    "severity": "WARNING",
                    "message": "private network alert",
                    "port": 4444,
                    "process": "private_process_name",
                },
            ],
        },
    })
    write_json(directory, "software_inventory.json", {
        "collected_at": timestamp,
        "total_packages": 2,
        "software": [
            {"name": "private_package_name", "version": "private_version"},
            {"name": "private_second_package", "version": "private_version_2"},
        ],
    })
    write_json(directory, "risk_report.json", {
        "generated_at": timestamp,
        "assessments": [
            {
                "package": "private_package_name",
                "installed_version": "private_version",
                "cve_id": "CVE-2099-12345",
                "reason": "private risk reasoning",
                "kev_listed": True,
                "confirmed_vulnerable": True,
                "overall_assessment": "MATCH",
                "cvss_severity": "HIGH",
            },
            {
                "package": "private_second_package",
                "installed_version": "private_version_2",
                "cve_id": "CVE-2099-54321",
                "reason": "private second reasoning",
                "kev_listed": True,
                "confirmed_vulnerable": False,
                "overall_assessment": "PARTIAL_MATCH",
                "cvss_severity": "MEDIUM",
            },
            {
                "package": "private_third_package",
                "kev_listed": True,
                "confirmed_vulnerable": False,
                "overall_assessment": "UNKNOWN",
                "cvss_severity": "UNKNOWN",
            },
        ],
    })
    write_json(directory, "intelligence_update_status.json", {
        "timestamp_utc": timestamp,
        "overall_status": "SUCCESS",
        "collectors": {"total": 3, "successful": 3},
        "pipeline": {
            "total": len(auto_update.PIPELINE),
            "successful": len(auto_update.PIPELINE),
            "results": [{
                "module": "security.risk_engine",
                "status": "SUCCESS",
            }],
        },
    })


class FakeResponse:
    def __init__(self, status_code=200, payload=None, json_error=None):
        self.status_code = status_code
        self.payload = payload
        self.json_error = json_error

    def json(self):
        if self.json_error:
            raise self.json_error
        return self.payload


def gemini_response(text):
    return FakeResponse(payload={
        "candidates": [{
            "content": {"parts": [{"text": text}]},
            "finishReason": "STOP",
        }],
    })


class SanitizedBriefingSnapshotTests(unittest.TestCase):
    @staticmethod
    def write_manual_assessment(directory, timestamp=NOW, total=90, confirmed=0):
        timestamp = timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp
        report_time = timestamp
        write_json(directory, "risk_report.json", {
            "generated_at": report_time,
            "total_assessments": total,
            "confirmed_vulnerabilities": confirmed,
            "assessments": [{
                "overall_assessment": "UNKNOWN",
                "cvss_severity": "UNKNOWN",
                "confirmed_vulnerable": False,
            } for _ in range(total)],
        })
        write_json(directory, "manual_assessment_status.json", {
            "assessment_type": "MANUAL_ASSESSMENT",
            "status": "SUCCESS",
            "timestamp_utc": timestamp,
            "risk_report_generated_at": report_time,
            "total_assessments": total,
            "confirmed_vulnerabilities": confirmed,
            "validated_modules": sorted(REQUIRED_MANUAL_MODULES),
        })

    def test_valid_manual_status_includes_unknown_and_confirmed_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write_manual_assessment(directory)
            snapshot = ai_briefing.build_sanitized_snapshot(directory, now=NOW)

        self.assertEqual(snapshot["data_status"]["vulnerability_assessments"], "CURRENT")
        self.assertEqual(snapshot["vulnerability_assessments"]["unknown_assessments"], 90)
        self.assertEqual(snapshot["vulnerability_assessments"]["confirmed_vulnerabilities"], 0)

    def test_manual_status_missing_or_stale_does_not_admit_assessments(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write_manual_assessment(directory)
            (Path(directory) / "manual_assessment_status.json").unlink()
            missing = ai_briefing.build_sanitized_snapshot(directory, now=NOW)
            self.assertEqual(missing["data_status"]["vulnerability_assessments"], "STALE")
            self.assertNotIn("vulnerability_assessments", missing)

            old = NOW - timedelta(hours=30)
            self.write_manual_assessment(directory, timestamp=old)
            stale = ai_briefing.build_sanitized_snapshot(directory, now=NOW)

        self.assertEqual(stale["data_status"]["vulnerability_assessments"], "STALE")
        self.assertNotIn("vulnerability_assessments", stale)

    def test_manual_status_rejects_mismatched_counts_and_invalid_timestamps(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write_manual_assessment(directory)
            manual_path = Path(directory) / "manual_assessment_status.json"
            manual = json.loads(manual_path.read_text(encoding="utf-8"))
            manual["confirmed_vulnerabilities"] = 1
            manual_path.write_text(json.dumps(manual), encoding="utf-8")
            mismatch = ai_briefing.build_sanitized_snapshot(directory, now=NOW)
            self.assertEqual(mismatch["data_status"]["vulnerability_assessments"], "STALE")

            manual["confirmed_vulnerabilities"] = 0
            manual["timestamp_utc"] = "not-a-timestamp"
            manual_path.write_text(json.dumps(manual), encoding="utf-8")
            invalid = ai_briefing.build_sanitized_snapshot(directory, now=NOW)

        self.assertEqual(invalid["data_status"]["vulnerability_assessments"], "STALE")

    def test_snapshot_aggregates_reports_and_excludes_sensitive_fields(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)

            snapshot = ai_briefing.build_sanitized_snapshot(
                temporary_directory,
                now=NOW,
            )

        self.assertEqual(snapshot["data_status"], {
            "system_monitoring": "CURRENT",
            "software_inventory": "CURRENT",
            "vulnerability_assessments": "CURRENT",
        })
        self.assertEqual(
            snapshot["system_monitoring"]["security_alert_counts"]["HIGH_CPU"],
            1,
        )
        self.assertEqual(
            snapshot["system_monitoring"]["wildcard_bound_endpoint_count"],
            1,
        )
        self.assertEqual(
            snapshot["software_inventory"]["installed_package_count"],
            2,
        )
        classifications = snapshot["vulnerability_assessments"]
        self.assertEqual(classifications["confirmed_vulnerabilities"], 1)
        self.assertEqual(classifications["unverified_candidates"], 2)
        self.assertEqual(classifications["unknown_assessments"], 1)

        serialized = json.dumps(snapshot)
        for sensitive_value in (
            "private_user_name",
            "private_process_name",
            "private alert details",
            "private network alert",
            "private_package_name",
            "private_version",
            "CVE-2099-12345",
            "93421",
            "4444",
            "0.0.0.0",
            "127.0.0.1",
        ):
            self.assertNotIn(sensitive_value, serialized)

    def test_alert_severities_are_counted_without_details_or_confirmation(self):
        def snapshot_with(alerts):
            with tempfile.TemporaryDirectory() as directory:
                write_current_reports(directory)
                path = Path(directory) / "system_report.json"
                report = json.loads(path.read_text(encoding="utf-8"))
                report["security_analysis"] = {"alerts": alerts}
                write_json(directory, "system_report.json", report)
                return ai_briefing.build_sanitized_snapshot(directory, now=NOW)

        info = {
            "type": "NETWORK_EXPOSURE", "severity": "INFO",
            "protocol": "UDP", "port": 16161,
            "process": "private_udp_process",
            "message": "private udp message",
        }
        snapshot = snapshot_with([
            info, info,
            {"type": "HIGH_CPU", "severity": "WARNING"},
            {"type": "HIGH_CPU"},
            {"type": "HIGH_CPU", "severity": ["INFO"]},
            "malformed",
        ])

        monitoring = snapshot["system_monitoring"]
        self.assertEqual(
            monitoring["security_alert_severity_counts"],
            {"WARNING": 1, "INFO": 2, "UNKNOWN": 2},
        )
        self.assertEqual(
            monitoring["security_alert_counts"]["NETWORK_EXPOSURE"], 2
        )
        self.assertEqual(
            snapshot["vulnerability_assessments"],
            snapshot_with([])["vulnerability_assessments"],
        )
        serialized = json.dumps(snapshot)
        for private_value in (
            "16161", "private_udp_process", "private udp message",
        ):
            self.assertNotIn(private_value, serialized)

    def test_missing_and_stale_reports_are_not_reported_as_zero_findings(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            missing = ai_briefing.build_sanitized_snapshot(
                temporary_directory,
                now=NOW,
            )
            self.assertEqual(set(missing["data_status"].values()), {"MISSING"})
            self.assertNotIn("system_monitoring", missing)
            self.assertNotIn("software_inventory", missing)
            self.assertNotIn("vulnerability_assessments", missing)

            old = (NOW - timedelta(days=3)).isoformat()
            write_current_reports(temporary_directory, now=NOW)
            for filename in (
                "system_report.json",
                "software_inventory.json",
                "risk_report.json",
                "intelligence_update_status.json",
            ):
                path = Path(temporary_directory) / filename
                report = json.loads(path.read_text(encoding="utf-8"))
                field = {
                    "system_report.json": "scan_time",
                    "software_inventory.json": "collected_at",
                    "risk_report.json": "generated_at",
                    "intelligence_update_status.json": "timestamp_utc",
                }[filename]
                report[field] = old
                path.write_text(json.dumps(report), encoding="utf-8")

            stale = ai_briefing.build_sanitized_snapshot(
                temporary_directory,
                now=NOW,
            )

        self.assertEqual(stale["data_status"]["system_monitoring"], "STALE")
        self.assertEqual(stale["data_status"]["software_inventory"], "STALE")
        self.assertEqual(stale["data_status"]["vulnerability_assessments"], "STALE")
        self.assertNotIn("system_monitoring", stale)
        self.assertNotIn("software_inventory", stale)
        self.assertNotIn("vulnerability_assessments", stale)

    def test_missing_risk_timestamp_uses_successful_current_update_timestamp(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            risk_path = Path(temporary_directory) / "risk_report.json"
            risk = json.loads(risk_path.read_text(encoding="utf-8"))
            risk.pop("generated_at")
            risk_path.write_text(json.dumps(risk), encoding="utf-8")

            snapshot = ai_briefing.build_sanitized_snapshot(
                temporary_directory,
                now=NOW,
            )

        self.assertEqual(
            snapshot["data_status"]["vulnerability_assessments"],
            "CURRENT",
        )
        self.assertEqual(
            snapshot["vulnerability_assessments"]["confirmed_vulnerabilities"],
            1,
        )


class GeminiBriefingTests(unittest.TestCase):
    def test_missing_api_key_is_handled_without_request(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with (
                patch.dict(os.environ, {}, clear=True),
                patch("security.ai_briefing.requests.post") as post,
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(temporary_directory)

        self.assertEqual(raised.exception.code, "not_configured")
        post.assert_not_called()

    def test_gemini_api_success_uses_sanitized_snapshot_and_returns_engine_labels(self):
        model_json = json.dumps({
            "summary": "The latest scans show one confirmed engine result.",
            "top_observations": ["A broad network binding was observed."],
            "recommended_next_steps": ["Review whether that service needs broad access."],
            "confirmed_vulnerabilities": 99,
            "risk_score": 100,
        })
        response = gemini_response(model_json)

        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                patch.dict(os.environ, {
                    "GEMINI_API_KEY": "test-key-value-must-not-leak",
                    "GEMINI_MODEL": "gemini-test-model",
                }),
                patch("security.ai_briefing.requests.post", return_value=response) as post,
            ):
                result = ai_briefing.generate_security_briefing(
                    temporary_directory,
                    now=NOW,
                )

        args, kwargs = post.call_args
        self.assertIn("gemini-test-model:generateContent", args[0])
        self.assertEqual(
            kwargs["headers"]["x-goog-api-key"],
            "test-key-value-must-not-leak",
        )
        self.assertEqual(kwargs["timeout"], ai_briefing.REQUEST_TIMEOUT)
        self.assertEqual(kwargs["timeout"], (4, 45))
        self.assertEqual(
            kwargs["json"]["generationConfig"]["thinkingConfig"],
            {"thinkingLevel": "low"},
        )
        self.assertIn(
            "INFO alerts are items to review, not confirmed vulnerabilities",
            json.dumps(kwargs["json"]),
        )
        sent_text = kwargs["json"]["contents"][0]["parts"][0]["text"]
        self.assertIn("security_alert_severity_counts", sent_text)
        for sensitive_value in (
            "test-key-value-must-not-leak",
            "private_user_name",
            "private_process_name",
            "private_package_name",
            "private_version",
            "CVE-2099-12345",
        ):
            self.assertNotIn(sensitive_value, sent_text)
        self.assertNotIn("confirmed_vulnerabilities", result)
        self.assertNotIn("risk_score", result)
        self.assertEqual(
            result["engine_classifications"]["confirmed_vulnerabilities"],
            1,
        )
        self.assertEqual(result["engine_classifications"]["unverified_candidates"], 2)

    def test_connection_and_read_timeouts_are_distinguished_safely(self):
        for timeout_error, diagnostic in (
            (requests.ConnectTimeout, "connect_timeout"),
            (requests.ReadTimeout, "read_timeout"),
        ):
            with self.subTest(diagnostic=diagnostic):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    write_current_reports(temporary_directory)
                    with (
                        patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}),
                        patch(
                            "security.ai_briefing.requests.post",
                            side_effect=timeout_error,
                        ),
                    ):
                        with self.assertRaises(ai_briefing.BriefingError) as raised:
                            ai_briefing.generate_security_briefing(
                                temporary_directory,
                                now=NOW,
                            )

                self.assertEqual(raised.exception.code, "timeout")
                self.assertEqual(raised.exception.diagnostic, diagnostic)
                self.assertNotIn("test-key", raised.exception.public_message)

    def test_unspecified_timeout_phase_is_reported_safely(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}),
                patch(
                    "security.ai_briefing.requests.post",
                    side_effect=requests.Timeout,
                ),
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(
                        temporary_directory,
                        now=NOW,
                    )

        self.assertEqual(raised.exception.code, "timeout")
        self.assertEqual(raised.exception.diagnostic, "timeout_unknown_phase")
        self.assertNotIn("test-key", raised.exception.public_message)

    def test_transport_failure_logs_only_exception_class(self):
        secret = "private-transport-detail-and-key"
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                patch.dict(os.environ, {"GEMINI_API_KEY": secret}),
                patch(
                    "security.ai_briefing.requests.post",
                    side_effect=requests.exceptions.SSLError(secret),
                ),
                self.assertLogs("security.ai_briefing", level="WARNING") as logs,
            ):
                with self.assertRaises(ai_briefing.BriefingError):
                    ai_briefing.generate_security_briefing(
                        temporary_directory,
                        now=NOW,
                    )

        output = "\n".join(logs.output)
        self.assertIn("type=transport", output)
        self.assertIn("exception_class=SSLError", output)
        self.assertNotIn(secret, output)
        self.assertNotIn("x-goog-api-key", output)
        self.assertNotIn("private_process_name", output)

    def test_http_5xx_logs_status_and_sanitized_provider_code_only(self):
        secret = "private-provider-message-and-key"
        response = FakeResponse(
            status_code=503,
            payload={"error": {"status": "UNAVAILABLE", "message": secret}},
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                # Clear other provider keys to prevent failover
                patch.dict(os.environ, {
                    "GEMINI_API_KEY": secret,
                    "GROQ_API_KEY": "",
                    "OPENROUTER_API_KEY": "",
                }),
                patch(
                    "security.ai_briefing.requests.post",
                    return_value=response,
                ) as post,
                patch("security.ai_briefing.time.sleep") as sleep,
                self.assertLogs("security.ai_briefing", level="WARNING") as logs,
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(
                        temporary_directory,
                        now=NOW,
                    )

        output = "\n".join(logs.output)
        self.assertEqual(raised.exception.code, "unavailable")
        self.assertEqual(raised.exception.public_message,
                         "Gemini is temporarily unavailable. The dashboard is still available.")
        self.assertIn("type=http", output)
        self.assertIn("status=503", output)
        self.assertIn("provider_code=UNAVAILABLE", output)
        self.assertNotIn(secret, output)
        self.assertNotIn("message", output)
        self.assertNotIn("x-goog-api-key", output)
        self.assertNotIn("private_process_name", output)
        self.assertEqual(post.call_count, 2)
        sleep.assert_called_once_with(2)

    def test_503_retries_once_and_returns_success(self):
        response = FakeResponse(
            status_code=503, payload={"error": {"status": "UNAVAILABLE"}}
        )
        success = gemini_response(json.dumps({
            "summary": "Current scans are ready for review.",
            "top_observations": [],
            "recommended_next_steps": [],
        }))
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}),
                patch(
                    "security.ai_briefing.requests.post",
                    side_effect=[response, success],
                ) as post,
                patch("security.ai_briefing.time.sleep") as sleep,
            ):
                result = ai_briefing.generate_security_briefing(
                    temporary_directory, now=NOW
                )

        self.assertEqual(result["summary"], "Current scans are ready for review.")
        self.assertEqual(post.call_count, 2)
        sleep.assert_called_once_with(2)

    def test_quota_error_is_reported_without_exposing_provider_body(self):
        response = FakeResponse(status_code=429, payload={"message": "private provider response"})
        with tempfile.TemporaryDirectory() as temporary_directory:
            write_current_reports(temporary_directory)
            with (
                # Clear other provider keys to prevent failover
                patch.dict(os.environ, {
                    "GEMINI_API_KEY": "test-key",
                    "GROQ_API_KEY": "",
                    "OPENROUTER_API_KEY": "",
                }),
                patch("security.ai_briefing.requests.post", return_value=response) as post,
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(
                        temporary_directory,
                        now=NOW,
                    )

        self.assertEqual(raised.exception.code, "quota")
        self.assertNotIn("private provider response", raised.exception.public_message)
        post.assert_called_once()

    def test_malformed_api_and_model_responses_are_handled(self):
        cases = (
            FakeResponse(status_code=200, json_error=ValueError("bad JSON")),
            FakeResponse(status_code=200, payload={"candidates": []}),
            gemini_response("not JSON"),
            gemini_response(json.dumps({"summary": "missing sections"})),
        )

        for response in cases:
            with self.subTest(response=response):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    write_current_reports(temporary_directory)
                    with (
                        patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}),
                        patch(
                            "security.ai_briefing.requests.post",
                            return_value=response,
                        ),
                    ):
                        with self.assertRaises(ai_briefing.BriefingError) as raised:
                            ai_briefing.generate_security_briefing(
                                temporary_directory,
                                now=NOW,
                            )
                self.assertEqual(raised.exception.code, "invalid_response")

    def test_missing_reports_create_local_unavailable_briefing_without_api_call(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with (
                patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}),
                patch("security.ai_briefing.requests.post") as post,
            ):
                result = ai_briefing.generate_security_briefing(
                    temporary_directory,
                    now=NOW,
                )

        post.assert_not_called()
        self.assertFalse(result["ai_generated"])
        self.assertIsNone(result["engine_classifications"]["confirmed_vulnerabilities"])
        self.assertIn("No current", result["summary"])

    def test_provider_order_falls_back_to_groq_and_records_provider(self):
        gemini_busy = FakeResponse(status_code=429, payload={})
        groq_ok = FakeResponse(payload={"choices": [{"message": {"content": json.dumps({
            "summary": "Aggregate data is ready.", "top_observations": [],
            "recommended_next_steps": [],
        })}}]})
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            with patch.dict(os.environ, {
                "GEMINI_API_KEY": "g-secret", "GROQ_API_KEY": "q-secret",
                "GROQ_MODEL": "test-groq", "OPENROUTER_API_KEY": "r-secret",
            }), patch("security.ai_briefing.requests.post", side_effect=[gemini_busy, groq_ok]) as post:
                result = ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual([call.args[0] for call in post.call_args_list], [
            ai_briefing.GEMINI_API_URL.format(ai_briefing.DEFAULT_GEMINI_MODEL),
            ai_briefing.GROQ_API_URL,
        ])
        self.assertEqual(result["provider"], "groq")
        self.assertEqual(result["model"], "test-groq")

    def test_authentication_failure_moves_to_next_provider_without_retry(self):
        unauthorized = FakeResponse(status_code=401, payload={})
        groq_ok = FakeResponse(payload={"choices": [{"message": {"content": json.dumps({
            "summary": "Aggregate data is ready.", "top_observations": [],
            "recommended_next_steps": [],
        })}}]})
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            with patch.dict(os.environ, {"GEMINI_API_KEY": "g-key", "GROQ_API_KEY": "q-key"}), patch(
                "security.ai_briefing.requests.post", side_effect=[unauthorized, groq_ok]
            ) as post:
                result = ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(post.call_count, 2)
        self.assertEqual(result["provider"], "groq")

    def test_groq_default_model_and_environment_override(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}, clear=True):
            providers = ai_briefing._configured_providers()
        self.assertEqual(providers[0].model, "openai/gpt-oss-120b")

        with patch.dict(os.environ, {
            "GROQ_API_KEY": "test-key", "GROQ_MODEL": "custom/model",
        }, clear=True):
            providers = ai_briefing._configured_providers()
        self.assertEqual(providers[0].model, "custom/model")

    def test_openrouter_uses_reported_free_model_in_metadata(self):
        content = json.dumps({"summary": "Aggregate data is ready.", "top_observations": [], "recommended_next_steps": []})
        router_ok = FakeResponse(payload={"model": "meta-llama/llama-3.3-70b-instruct:free", "choices": [{"message": {"content": content}}]})
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            # Clear Gemini and Groq keys to ensure OpenRouter is used
            with patch.dict(os.environ, {
                "OPENROUTER_API_KEY": "r-key",
                "GEMINI_API_KEY": "",
                "GROQ_API_KEY": "",
            }), patch(
                "security.ai_briefing.requests.post", return_value=router_ok
            ) as post:
                result = ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(post.call_args.kwargs["json"]["model"], "openrouter/free")
        self.assertEqual(result["provider"], "openrouter")
        self.assertEqual(result["model"], "meta-llama/llama-3.3-70b-instruct:free")

    def test_openrouter_combines_supported_text_parts(self):
        content = json.dumps({
            "summary": "Aggregate data is ready.",
            "top_observations": ["Two text parts"],
            "recommended_next_steps": [],
        })
        router_ok = FakeResponse(payload={
            "model": "vendor/model:free",
            "choices": [{"message": {"content": [
                {"type": "text", "text": content[:20]},
                {"type": "image", "image_url": "ignored"},
                {"type": "text", "text": content[20:]},
            ]}, "finish_reason": "stop"}],
            "usage": {"cost": 0},
        })
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            with patch.dict(os.environ, {"OPENROUTER_API_KEY": "r-key"}), patch(
                "security.ai_briefing.requests.post", return_value=router_ok
            ):
                result = ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(result["top_observations"], ["Two text parts"])

    def test_openrouter_rejects_empty_incomplete_and_malformed_output(self):
        responses = (
            {"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]},
            {"choices": [{"message": {"content": "{\\\"summary\\\":"}, "finish_reason": "length"}]},
            {"choices": [{"message": {"content": "not JSON"}, "finish_reason": "stop"}]},
            {"error": {"code": "provider_error"}},
        )
        for payload in responses:
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as directory:
                write_current_reports(directory)
                with patch.dict(os.environ, {"OPENROUTER_API_KEY": "r-key"}), patch(
                    "security.ai_briefing.requests.post",
                    return_value=FakeResponse(payload=payload),
                ):
                    with self.assertRaises(ai_briefing.BriefingError) as raised:
                        ai_briefing.generate_security_briefing(directory, now=NOW)
            self.assertEqual(raised.exception.code, "invalid_response")

    def test_openrouter_paid_model_response_is_rejected(self):
        content = json.dumps({"summary": "Aggregate data is ready.", "top_observations": [], "recommended_next_steps": []})
        paid_model = FakeResponse(payload={"model": "vendor/paid-model", "choices": [{"message": {"content": content}}]})
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            # Clear Gemini and Groq keys to ensure OpenRouter is used
            with patch.dict(os.environ, {
                "OPENROUTER_API_KEY": "r-key",
                "GEMINI_API_KEY": "",
                "GROQ_API_KEY": "",
            }), patch(
                "security.ai_briefing.requests.post", return_value=paid_model
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(raised.exception.code, "invalid_response")
        self.assertNotIn("vendor/paid-model", raised.exception.public_message)

    def test_openrouter_positive_usage_cost_is_rejected(self):
        content = json.dumps({
            "summary": "Aggregate data is ready.", "top_observations": [],
            "recommended_next_steps": [],
        })
        paid_usage = FakeResponse(payload={
            "model": "vendor/model:free",
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"cost": 0.001},
        })
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            # Clear Gemini and Groq keys to ensure OpenRouter is used
            with patch.dict(os.environ, {
                "OPENROUTER_API_KEY": "r-key",
                "GEMINI_API_KEY": "",
                "GROQ_API_KEY": "",
            }), patch(
                "security.ai_briefing.requests.post", return_value=paid_usage
            ):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(raised.exception.code, "invalid_response")

    def test_openrouter_uses_free_router_and_all_provider_failure_is_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            write_current_reports(directory)
            env = {"GEMINI_API_KEY": "g-key", "GROQ_API_KEY": "q-key", "OPENROUTER_API_KEY": "r-key"}
            failures = [FakeResponse(status_code=503, payload={}), FakeResponse(status_code=503, payload={}), FakeResponse(status_code=429, payload={}), FakeResponse(status_code=400, payload={})]
            with patch.dict(os.environ, env), patch("security.ai_briefing.requests.post", side_effect=failures) as post, patch("security.ai_briefing.time.sleep"):
                with self.assertRaises(ai_briefing.BriefingError) as raised:
                    ai_briefing.generate_security_briefing(directory, now=NOW)
        self.assertEqual(raised.exception.code, "api_error")
        self.assertEqual(post.call_args_list[3].kwargs["json"]["model"], "openrouter/free")
        self.assertNotIn("r-key", str(raised.exception))


class BriefingDashboardEndpointTests(unittest.TestCase):
    def test_success_response_and_empty_body_contract(self):
        briefing = {
            "summary": "Safe summary",
            "top_observations": [],
            "recommended_next_steps": [],
        }
        with patch("dashboard.app.generate_security_briefing", return_value=briefing):
            response = dashboard_app.test_client().post(
                "/api/security-briefing",
                json={},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["summary"], "Safe summary")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_missing_key_and_invalid_requests_fail_without_breaking_dashboard(self):
        with patch(
            "dashboard.app.generate_security_briefing",
            side_effect=ai_briefing.BriefingError(
                "not_configured",
                "AI briefing is unavailable because Gemini is not configured.",
            ),
        ):
            response = dashboard_app.test_client().post(
                "/api/security-briefing",
                json={},
            )
            bad_body = dashboard_app.test_client().post(
                "/api/security-briefing",
                json={"report": "must not be accepted"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertNotIn("GEMINI_API_KEY", response.get_data(as_text=True))
        self.assertEqual(bad_body.status_code, 400)

    def test_cross_origin_request_is_rejected_before_gemini_call(self):
        with patch("dashboard.app.generate_security_briefing") as generate:
            response = dashboard_app.test_client().post(
                "/api/security-briefing",
                json={},
                headers={"Origin": "https://attacker.example"},
            )

        self.assertEqual(response.status_code, 403)
        generate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
