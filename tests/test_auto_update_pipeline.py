import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from dashboard.app import app as dashboard_app
from dashboard.app import get_dashboard_data
from intelligence import auto_update
from security import risk_engine
from security import manual_assessment_status


def writer_shaped_report_for(stage):
    """Return an empty report fixture shaped from the corresponding writer."""
    module = stage["module"]
    timestamp = datetime.now(timezone.utc).isoformat()

    if module == "intelligence.nvd_collector":
        return {
            "collected_at": timestamp,
            "total_cves": 0,
            "vulnerabilities": [],
        }
    if module == "intelligence.kev_collector":
        return {
            "collected_at": timestamp,
            "total_vulnerabilities": 0,
            "vulnerabilities": [],
        }
    if module == "intelligence.attack_collector":
        return {
            "collected_at": timestamp,
            "total_techniques": 0,
            "techniques": [],
        }
    if module == "monitoring.software_inventory":
        return {
            "collected_at": timestamp,
            "total_packages": 0,
            "software": [],
        }
    if module == "security.vulnerability_matcher":
        return {
            "total_installed_packages": 0,
            "total_candidates": 0,
            "candidates": [],
        }
    if module == "intelligence.cve_enricher":
        return {
            "collected_at": timestamp,
            "requested_cves": 0,
            "retrieved_cves": 0,
            "missing_cves": [],
            "records_with_cpe_data": 0,
            "vulnerabilities": [],
        }
    if module == "security.kali_package_checker":
        return {
            "checked_at": timestamp,
            "total_packages_checked": 0,
            "packages": [],
        }
    if module == "intelligence.debian_security_collector":
        return {
            "collected_at": timestamp,
            "total_installed_packages": 0,
            "source_packages_checked": 0,
            "total_findings": 0,
            "vulnerable_count": 0,
            "uncertain_count": 0,
            "findings": [],
        }
    if module == "security.changelog_checker":
        return {
            "generated_at": timestamp,
            "total_candidates": 0,
            "unique_checks": 0,
            "results": [],
        }
    if module == "security.evidence_validator":
        return {
            "generated_at": timestamp,
            "total_records": 0,
            "results": [],
        }
    if module == "security.risk_engine":
        return {
            "generated_at": timestamp,
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
            "configuration_matches": 0,
            "configuration_no_matches": 0,
            "configuration_unknown": 0,
            "partial_matches": 0,
            "assessments": [],
        }

    raise AssertionError(f"No writer-shaped fixture for {module}")


class AutoUpdatePipelineTests(unittest.TestCase):
    def test_pipeline_dependency_order(self):
        modules = [stage["module"] for stage in auto_update.PIPELINE]

        self.assertEqual(
            modules,
            [
                "monitoring.software_inventory",
                "security.vulnerability_matcher",
                "intelligence.cve_enricher",
                "security.kali_package_checker",
                "intelligence.debian_security_collector",
                "security.changelog_checker",
                "security.evidence_validator",
                "security.risk_engine",
            ],
        )

    def test_run_module_rejects_unchanged_existing_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            original = json.dumps(writer_shaped_report_for({
                "module": "security.risk_engine"
            }))
            report_path.write_text(original, encoding="utf-8")
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        ["python"], 0, stdout="", stderr=""
                    ),
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertEqual(report_path.read_text(encoding="utf-8"), original)
            self.assertEqual(list((report_dir / "backups").glob("*.bak")), [])

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(
            result["message"],
            "Report was not refreshed during this run.",
        )

    def test_run_module_accepts_report_rewritten_by_successful_stage(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            report_path.write_text(
                json.dumps(writer_shaped_report_for({
                    "module": "security.risk_engine"
                })),
                encoding="utf-8",
            )
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def successful_stage(command, **kwargs):
                report_path.write_text(
                    json.dumps(writer_shaped_report_for({
                        "module": "security.risk_engine"
                    })),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(
                    command, 0, stdout="", stderr=""
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=successful_stage,
                ),
            ):
                result = auto_update.run_module(stage)

        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(
            result["message"],
            "Report structure validated successfully.",
        )

    def test_failed_stage_restores_preexisting_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            original = json.dumps(writer_shaped_report_for({
                "module": "security.risk_engine"
            }))
            report_path.write_text(original, encoding="utf-8")
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def failed_stage(command, **kwargs):
                report_path.write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr="stage failed"
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=failed_stage,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertEqual(report_path.read_text(encoding="utf-8"), original)

        self.assertEqual(result["status"], "FAILED")

    def test_timeout_restores_preexisting_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            backup_dir = report_dir / "backups"
            report_path = report_dir / "risk_report.json"
            original = json.dumps(writer_shaped_report_for({
                "module": "security.risk_engine"
            }))
            report_path.write_text(original, encoding="utf-8")
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def timed_out(command, **kwargs):
                report_path.write_text("partial output", encoding="utf-8")
                raise subprocess.TimeoutExpired(command, timeout=1)

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", backup_dir),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=timed_out,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertEqual(report_path.read_text(encoding="utf-8"), original)
            self.assertEqual(list(backup_dir.glob("*.bak")), [])

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Execution exceeded", result["message"])

    def test_invalid_json_restores_preexisting_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            backup_dir = report_dir / "backups"
            report_path = report_dir / "risk_report.json"
            original = json.dumps(writer_shaped_report_for({
                "module": "security.risk_engine"
            }))
            report_path.write_text(original, encoding="utf-8")
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def invalid_output(command, **kwargs):
                report_path.write_text("{invalid json", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 0, stdout="", stderr=""
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", backup_dir),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=invalid_output,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertEqual(report_path.read_text(encoding="utf-8"), original)
            self.assertEqual(list(backup_dir.glob("*.bak")), [])

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Report validation failed", result["message"])

    def test_restore_failure_retains_persistent_backup(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            backup_dir = report_dir / "backups"
            report_path = report_dir / "risk_report.json"
            original = json.dumps(writer_shaped_report_for({
                "module": "security.risk_engine"
            }))
            report_path.write_text(original, encoding="utf-8")
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }
            real_replace = os.replace

            def fail_atomic_restore(source, destination):
                if Path(destination) == report_path:
                    raise OSError("simulated atomic restore failure")
                return real_replace(source, destination)

            def failed_stage(command, **kwargs):
                report_path.write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr="stage failed"
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", backup_dir),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=failed_stage,
                ),
                patch(
                    "intelligence.auto_update.os.replace",
                    side_effect=fail_atomic_restore,
                ),
            ):
                result = auto_update.run_module(stage)

            backups = list(backup_dir.glob("risk_report.json.*.bak"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original)
            self.assertEqual(
                stat.S_IMODE(backups[0].stat().st_mode),
                0o600,
            )

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("simulated atomic restore failure", result["message"])
        self.assertIn(str(backups[0]), result["message"])

    def test_failed_stage_removes_newly_created_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def failed_new_output(command, **kwargs):
                report_path.write_text("{partial", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 0, stdout="", stderr=""
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=failed_new_output,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertFalse(report_path.exists())

        self.assertEqual(result["status"], "FAILED")

    def test_failed_stage_removes_new_empty_directory_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def failed_with_empty_directory(command, **kwargs):
                report_path.mkdir()
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr="stage failed"
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=failed_with_empty_directory,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertFalse(report_path.exists())

        self.assertEqual(result["status"], "FAILED")
        self.assertNotIn("cleanup failed", result["message"])

    def test_failed_stage_preserves_nonempty_directory_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            report_path = report_dir / "risk_report.json"
            child_path = report_path / "partial.json"
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }

            def failed_with_nonempty_directory(command, **kwargs):
                report_path.mkdir()
                child_path.write_text("partial", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr="stage failed"
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=failed_with_nonempty_directory,
                ),
            ):
                result = auto_update.run_module(stage)

            self.assertTrue(child_path.is_file())
            self.assertEqual(child_path.read_text(encoding="utf-8"), "partial")

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("directory was preserved", result["message"])

    def test_schema_validation_rejects_malformed_reports(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_path = Path(temporary_directory) / "report.json"

            for stage in auto_update.COLLECTORS + auto_update.PIPELINE:
                with self.subTest(module=stage["module"]):
                    report_path.write_text("{}", encoding="utf-8")
                    valid, message, _ = auto_update.validate_report(
                        report_path,
                        stage,
                    )
                    self.assertFalse(valid, message)

    def test_schema_validation_accepts_empty_primary_result_lists(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_path = Path(temporary_directory) / "report.json"

            for stage in auto_update.COLLECTORS + auto_update.PIPELINE:
                with self.subTest(module=stage["module"]):
                    report_path.write_text(
                        json.dumps(writer_shaped_report_for(stage)),
                        encoding="utf-8",
                    )
                    valid, message, _ = auto_update.validate_report(
                        report_path,
                        stage,
                    )
                    self.assertTrue(valid, message)

    def test_backup_cleanup_failure_does_not_fail_valid_stage(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            backup_dir = report_dir / "backups"
            report_path = report_dir / "risk_report.json"
            report_path.write_text(
                json.dumps(writer_shaped_report_for({
                    "module": "security.risk_engine"
                })),
                encoding="utf-8",
            )
            stage = {
                "name": "Risk Assessment",
                "module": "security.risk_engine",
                "report": "risk_report.json",
            }
            original_unlink = Path.unlink

            def fail_backup_cleanup(path, *args, **kwargs):
                if path.parent == backup_dir and path.suffix == ".bak":
                    raise OSError("simulated backup cleanup failure")
                return original_unlink(path, *args, **kwargs)

            def successful_stage(command, **kwargs):
                report_path.write_text(
                    json.dumps(writer_shaped_report_for({
                        "module": "security.risk_engine"
                    })),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(
                    command, 0, stdout="", stderr=""
                )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", backup_dir),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    side_effect=successful_stage,
                ),
                patch.object(Path, "unlink", fail_backup_cleanup),
            ):
                result = auto_update.run_module(stage)

            backups = list(backup_dir.glob("risk_report.json.*.bak"))

        self.assertEqual(result["status"], "SUCCESS")
        self.assertIn("Backup cleanup warning", result["message"])
        self.assertEqual(len(backups), 1)

    def test_missing_kali_package_report_fails(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            stage = next(
                item for item in auto_update.PIPELINE
                if item["module"] == "security.kali_package_checker"
            )

            with (
                patch.object(auto_update, "REPORTS_DIR", report_dir),
                patch.object(auto_update, "BACKUP_DIR", report_dir / "backups"),
                patch(
                    "intelligence.auto_update.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        ["python"], 0, stdout="", stderr=""
                    ),
                ),
            ):
                result = auto_update.run_module(stage)

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["message"], "Report file was not created.")

    def test_later_stages_are_skipped_after_failure(self):
        def fake_run_module(stage):
            status = (
                "FAILED"
                if stage["module"] == "security.kali_package_checker"
                else "SUCCESS"
            )
            return {
                "name": stage["name"],
                "module": stage["module"],
                "status": status,
                "message": "simulated result",
            }

        with patch(
            "intelligence.auto_update.run_module",
            side_effect=fake_run_module,
        ):
            results = auto_update.run_pipeline()

        by_module = {item["module"]: item for item in results}
        self.assertEqual(
            by_module["security.kali_package_checker"]["status"],
            "FAILED",
        )
        self.assertEqual(
            by_module["security.changelog_checker"]["status"],
            "SKIPPED",
        )
        self.assertEqual(
            by_module["security.evidence_validator"]["status"],
            "SKIPPED",
        )
        self.assertEqual(
            by_module["security.risk_engine"]["status"],
            "SKIPPED",
        )

    def test_validated_evidence_remains_optional_in_risk_engine(self):
        reports = {
            "vulnerability_candidates.json": {"candidates": []},
            "nvd_enrichment.json": {"vulnerabilities": []},
            "kali_package_report.json": {"packages": []},
            "validated_evidence.json": None,
        }

        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)

            with (
                patch.object(risk_engine, "REPORT_DIR", report_dir),
                patch(
                    "security.risk_engine.load_json",
                    side_effect=lambda filename: reports.get(filename),
                ),
            ):
                risk_engine.main()

            output_path = report_dir / "risk_report.json"
            self.assertTrue(output_path.is_file())
            output = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(output["assessments"], [])


class AutoUpdateCommandExitTests(unittest.TestCase):
    def test_main_returns_zero_for_successful_update(self):
        with patch.object(
            auto_update,
            "update_all",
            return_value={"overall_status": "SUCCESS"},
        ):
            self.assertEqual(auto_update.main(), 0)

    def test_main_returns_nonzero_for_failed_update_statuses(self):
        for status in (
            "INTELLIGENCE_UPDATE_FAILED",
            "ASSESSMENT_PIPELINE_FAILED",
            "UNKNOWN",
        ):
            with self.subTest(status=status), patch.object(
                auto_update,
                "update_all",
                return_value={"overall_status": status},
            ):
                self.assertNotEqual(auto_update.main(), 0)

    def test_main_returns_nonzero_when_final_status_is_missing(self):
        with patch.object(auto_update, "update_all", return_value={}):
            self.assertNotEqual(auto_update.main(), 0)


class DashboardRiskFreshnessTests(unittest.TestCase):
    @staticmethod
    def reports_for(risk_report, update_status):
        return {
            "risk_report.json": risk_report,
            "intelligence_update_status.json": update_status,
            "manual_assessment_status.json": {},
        }

    def get_data(self, risk_report, update_status, manual_status=None):
        reports = self.reports_for(risk_report, update_status)
        reports["manual_assessment_status.json"] = manual_status or {}
        with patch(
            "dashboard.app.load_json",
            side_effect=lambda filename, default=None: reports.get(filename, {}),
        ):
            return get_dashboard_data()

    @staticmethod
    def successful_update(timestamp):
        return {
            "timestamp_utc": timestamp,
            "overall_status": "SUCCESS",
            "collectors": {"total": 3, "successful": 3},
            "pipeline": {
                "total": len(auto_update.PIPELINE),
                "successful": len(auto_update.PIPELINE),
                "results": [
                    {
                        "module": "security.risk_engine",
                        "status": "SUCCESS",
                    }
                ],
            },
        }

    @staticmethod
    def successful_manual_assessment(timestamp, risk_timestamp=None):
        return {
            "assessment_type": "MANUAL_ASSESSMENT",
            "status": "SUCCESS",
            "timestamp_utc": timestamp,
            "risk_report_generated_at": risk_timestamp or timestamp,
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
            "validated_modules": [stage["module"] for stage in auto_update.PIPELINE],
        }

    def test_dashboard_marks_failed_or_skipped_risk_stage_stale(self):
        now = datetime.now(timezone.utc)
        for stage_status in ("FAILED", "SKIPPED"):
            with self.subTest(stage_status=stage_status):
                update = self.successful_update(now.isoformat())
                update["overall_status"] = "ASSESSMENT_PIPELINE_FAILED"
                update["pipeline"]["results"][0]["status"] = stage_status
                risk = {
                    "generated_at": now.isoformat(),
                    "assessments": [{"cve_id": "CVE-2026-1234"}],
                }

                data = self.get_data(risk, update)

                self.assertTrue(data["risk_stale"])
                self.assertEqual(data["risk_total"], 1)

    def test_dashboard_accepts_current_report_with_successful_stage(self):
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()
        risk = {
            "generated_at": timestamp,
            "assessments": [],
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
        }

        data = self.get_data(risk, self.successful_update(timestamp))

        self.assertFalse(data["risk_stale"])

    def test_dashboard_accepts_distinct_current_manual_assessment(self):
        timestamp = datetime.now(timezone.utc).isoformat()
        risk = {
            "generated_at": timestamp,
            "assessments": [],
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
        }
        manual = self.successful_manual_assessment(timestamp)

        data = self.get_data(risk, {}, manual)

        self.assertFalse(data["risk_stale"])

    def test_manual_assessment_rejects_stale_timestamp_and_incomplete_stages(self):
        now = datetime.now(timezone.utc)
        old = (now - timedelta(hours=30)).isoformat()
        current = now.isoformat()
        risk = {
            "generated_at": current,
            "assessments": [],
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
        }

        stale_data = self.get_data(
            risk, {}, self.successful_manual_assessment(old, current)
        )
        self.assertTrue(stale_data["risk_stale"])

        incomplete = self.successful_manual_assessment(current)
        incomplete["validated_modules"].remove("security.evidence_validator")
        incomplete_data = self.get_data(risk, {}, incomplete)
        self.assertTrue(incomplete_data["risk_stale"])

    def test_manual_status_writer_validates_artifacts_without_touching_risk_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_dir = Path(temporary_directory)
            for stage in auto_update.PIPELINE:
                (report_dir / stage["report"]).write_text(
                    json.dumps(writer_shaped_report_for(stage)),
                    encoding="utf-8",
                )
            risk_path = report_dir / "risk_report.json"
            original_risk = risk_path.read_bytes()

            status = manual_assessment_status.create_manual_assessment_status(
                report_dir
            )

            self.assertEqual(risk_path.read_bytes(), original_risk)
            self.assertEqual(status["assessment_type"], "MANUAL_ASSESSMENT")
            self.assertEqual(len(status["validated_modules"]), len(auto_update.PIPELINE))
            self.assertIn("does not indicate", status["note"])

    def test_manual_status_writer_rejects_incomplete_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with self.assertRaisesRegex(ValueError, "Cannot record manual assessment"):
                manual_assessment_status.create_manual_assessment_status(
                    Path(temporary_directory)
                )

    def test_manual_status_writer_rejects_stale_future_and_out_of_order_reports(self):
        now = datetime.now(timezone.utc)
        current = now - timedelta(seconds=10)
        cases = (
            ("stale", "monitoring.software_inventory", "collected_at", now - timedelta(hours=30), "outside the freshness window"),
            ("future", "intelligence.cve_enricher", "collected_at", now + timedelta(minutes=5), "is in the future"),
            ("out of order", "security.evidence_validator", "generated_at", now - timedelta(seconds=5), "later than the risk report"),
        )

        for label, target_module, timestamp_field, timestamp, expected_error in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary_directory:
                report_dir = Path(temporary_directory)
                reports = {}
                for stage in auto_update.PIPELINE:
                    data = writer_shaped_report_for(stage)
                    schema = auto_update.REPORT_SCHEMAS[stage["module"]]
                    for field in schema.get("timestamps", ()):
                        data[field] = current.isoformat()
                    reports[stage["module"]] = data

                reports[target_module][timestamp_field] = timestamp.isoformat()
                for stage in auto_update.PIPELINE:
                    (report_dir / stage["report"]).write_text(
                        json.dumps(reports[stage["module"]]),
                        encoding="utf-8",
                    )

                with self.assertRaisesRegex(ValueError, expected_error):
                    manual_assessment_status.create_manual_assessment_status(
                        report_dir
                    )

    def test_dashboard_uses_update_timestamp_when_report_timestamp_is_absent(self):
        timestamp = datetime.now(timezone.utc).isoformat()
        risk = {"assessments": []}

        data = self.get_data(risk, self.successful_update(timestamp))

        self.assertFalse(data["risk_stale"])

    def test_dashboard_falls_back_for_malformed_report_timestamp(self):
        timestamp = datetime.now(timezone.utc).isoformat()
        risk = {"generated_at": "not-a-time", "assessments": []}

        data = self.get_data(risk, self.successful_update(timestamp))

        self.assertFalse(data["risk_stale"])

    def test_dashboard_rejects_invalid_future_old_and_out_of_order_timestamps(self):
        now = datetime.now(timezone.utc)
        current = now.isoformat()
        old = (now - timedelta(hours=30)).isoformat()
        future = (now + timedelta(minutes=5)).isoformat()

        cases = (
            ("missing update timestamp", current, None),
            ("invalid update timestamp", current, "not-a-time"),
            ("future update timestamp", current, future),
            ("old report timestamp", old, current),
            ("invalid report and update timestamps", "not-a-time", "not-a-time"),
            ("future report timestamp", future, current),
            ("report later than update completion", future, current),
        )

        for label, report_time, update_time in cases:
            with self.subTest(label=label):
                update = self.successful_update(update_time)
                risk = {"generated_at": report_time, "assessments": []}
                data = self.get_data(risk, update)
                self.assertTrue(data["risk_stale"])

    @unittest.skip("Freshness labels removed in dashboard simplification")
    def test_dashboard_renders_current_and_stale_labels(self):
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()

        for stage_status, expected_label in (
            ("SUCCESS", "CURRENT RESULTS"),
            ("SKIPPED", "STALE RESULTS"),
        ):
            with self.subTest(expected_label=expected_label):
                update = self.successful_update(timestamp)
                update["pipeline"]["results"][0]["status"] = stage_status
                if stage_status != "SUCCESS":
                    update["overall_status"] = "ASSESSMENT_PIPELINE_FAILED"

                reports = self.reports_for(
                    {"generated_at": timestamp, "assessments": []},
                    update,
                )
                with (
                    patch(
                        "dashboard.app.load_json",
                        side_effect=lambda filename, default=None: reports.get(
                            filename, {}
                        ),
                    ),
                    dashboard_app.test_client() as client,
                ):
                    response = client.get("/")

                self.assertEqual(response.status_code, 200)
                self.assertIn(
                    expected_label,
                    response.get_data(as_text=True),
                )

    @unittest.skip("Freshness labels removed in dashboard simplification")
    def test_refresh_updates_risk_freshness_label(self):
        template_path = (
            Path(__file__).resolve().parents[1]
            / "dashboard"
            / "templates"
            / "index.html"
        )
        template = template_path.read_text(encoding="utf-8")
        start = template.index("    function updateSystemStatus(")
        end = template.index(
            '    document.getElementById("newsSearch")',
            start,
        )
        refresh_functions = template[start:end]

        javascript = (
            'const assert = require("node:assert/strict");\n'
            + "let currentNewsArticles = [];\n"
            + "function renderNews() {}\n"
            + refresh_functions
            + "\n"
            + """
const badge = {
    classList: { remove() {}, add() {} },
    dataset: {},
    title: "",
    textContent: ""
};
const freshness = { textContent: "" };
const metrics = Array.from({ length: 6 }, () => ({ textContent: "" }));
const panelCounts = [{ textContent: "" }, { textContent: "" }];
const nodes = { systemStatus: badge, riskFreshness: freshness };
let payload = {
    service_status: "ONLINE",
    service_message: "ok",
    nvd_total: 0,
    kev_total: 0,
    attack_total: 0,
    software_total: 0,
    risk_total: 0,
    confirmed: 0,
    assessments: [],
    news_articles: [],
    network_endpoints: 0,
    process_total: 0,
    alerts: 0,
    scan_time: "N/A",
    update_status: "SUCCESS",
    collector_success: 3,
    collector_total: 3,
    pipeline_success: 7,
    pipeline_total: 7,
    update_timestamp: "now",
    risk_stale: true
};

global.fetch = async () => ({ ok: true, json: async () => payload });
global.document = {
    getElementById: id => nodes[id] || null,
    querySelectorAll: selector => {
        if (selector === ".metric-value") return metrics;
        if (selector === ".panel-count") return panelCounts;
        return [];
    },
    querySelector: () => null
};

(async () => {
    await refreshDashboard();
    assert.equal(freshness.textContent, "STALE RESULTS");
    payload = { ...payload, risk_stale: false };
    await refreshDashboard();
    assert.equal(freshness.textContent, "CURRENT RESULTS");
})().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
"""
        )

        result = subprocess.run(
            [shutil.which("node"), "-e", javascript],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )


if __name__ == "__main__":
    unittest.main()
