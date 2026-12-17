import subprocess
import unittest
from unittest.mock import patch

from security.debian_version import compare_versions
from security.version_checker import is_version_affected
from security.changelog_checker import compare_versions as changelog_compare
from security import risk_engine


class DebianVersionTests(unittest.TestCase):
    def test_dpkg_ordering_rules(self):
        cases = [
            ("2:1.0-1", "gt", "1:99.0-99"),  # epoch
            ("1.10", "gt", "1.9"),  # upstream version
            ("1.0-2", "gt", "1.0-1"),  # Debian revision
            ("1.0~rc1", "lt", "1.0"),  # tilde
            ("1.0-1+kali1", "gt", "1.0-1"),  # Kali suffix
            ("1.0-1", "eq", "1.0-1"),
            ("1.0-1", "ne", "1.0-2"),
            ("1.0-1", "le", "1.0-1"),
            ("1.0-2", "ge", "1.0-1"),
        ]
        for left, operator, right in cases:
            with self.subTest(left=left, operator=operator, right=right):
                self.assertTrue(compare_versions(left, operator, right))

    def test_all_operators_return_expected_results(self):
        expected = {
            "lt": True,
            "le": True,
            "eq": False,
            "ne": True,
            "ge": False,
            "gt": False,
        }
        for operator, value in expected.items():
            with self.subTest(operator=operator):
                self.assertIs(compare_versions("1.0-1", operator, "1.0-2"), value)

    def test_nvd_exact_and_boundary_checks_use_operator_argument_order(self):
        self.assertIs(
            is_version_affected(
                "1.10-1", {"vulnerable": True, "version": "1.10"}
            ),
            True,
        )
        self.assertIs(
            is_version_affected(
                "1.9-1", {"vulnerable": True, "version": "1.10"}
            ),
            False,
        )
        self.assertIs(
            is_version_affected(
                "1.10-1",
                {
                    "vulnerable": True,
                    "version_start_including": "1.9",
                    "version_end_excluding": "1.11",
                },
            ),
            True,
        )
        self.assertIs(
            is_version_affected(
                "1.8-1",
                {
                    "vulnerable": True,
                    "version_start_including": "1.9",
                    "version_end_excluding": "1.11",
                },
            ),
            False,
        )

    def test_invalid_versions_and_operator_rejected(self):
        for left in ("not a version", "", None):
            with self.subTest(left=left), self.assertRaises(ValueError):
                compare_versions(left, "eq", "1.0")
        with self.assertRaises(ValueError):
            compare_versions("1.0", "==", "1.0")

    @patch("security.debian_version.subprocess.run", side_effect=FileNotFoundError)
    def test_missing_dpkg_fails_closed(self, run):
        with self.assertRaises(RuntimeError):
            compare_versions("1.0", "eq", "1.0")

    @patch("security.debian_version.subprocess.run", side_effect=subprocess.TimeoutExpired("dpkg", 10))
    def test_timeout_fails_closed(self, run):
        with self.assertRaises(RuntimeError):
            compare_versions("1.0", "eq", "1.0")

    @patch("security.debian_version.subprocess.run", return_value=type("Result", (), {"returncode": 2, "stderr": "bad"})())
    def test_subprocess_error_fails_closed(self, run):
        with self.assertRaises(RuntimeError):
            compare_versions("1.0", "eq", "1.0")

    @patch("security.debian_version.subprocess.run", side_effect=FileNotFoundError)
    def test_assessment_remains_unknown_when_comparison_unavailable(self, run):
        self.assertIsNone(is_version_affected(
            "1.0-1", {"vulnerable": True, "version": "1.0"}
        ))
        self.assertEqual(
            changelog_compare("1.0-1", "1.0-1"),
            "VERSION_RELATION_UNKNOWN",
        )

    @patch("security.debian_version.subprocess.run", side_effect=FileNotFoundError)
    def test_unavailable_comparison_remains_unknown_through_risk_assessment(self, run):
        candidate = {
            "package": "openssl",
            "source_package": "openssl",
            "installed_version": "1.0-1",
            "cve_id": "CVE-2099-1234",
        }
        enrichment = {
            "CVE-2099-1234": {
                "configurations": [{
                    "nodes": [{
                        "cpeMatch": [{
                            "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                            "vulnerable": True,
                            "version": "1.0",
                        }]
                    }]
                }]
            }
        }

        assessment = risk_engine.assess_candidate(
            candidate, enrichment, {}, {}
        )

        self.assertEqual(assessment["nvd_version_assessment"], "UNKNOWN")
        self.assertEqual(assessment["application_version_assessment"], "UNKNOWN")
        self.assertEqual(assessment["overall_assessment"], "UNKNOWN")
        self.assertFalse(assessment["confirmed_vulnerable"])

    @patch("security.kali_package_checker.compare_versions", side_effect=RuntimeError)
    @patch("security.kali_package_checker.subprocess.run")
    def test_unavailable_candidate_comparison_is_unknown(self, run, compare):
        run.return_value = type("Result", (), {
            "returncode": 0,
            "stdout": "Installed: 1.0-1\nCandidate: 1.0-2\n",
        })()
        from security.kali_package_checker import get_package_evidence

        evidence = get_package_evidence("sample")
        self.assertEqual(evidence["update_status"], "VERSION_COMPARISON_UNKNOWN")


if __name__ == "__main__":
    unittest.main()
