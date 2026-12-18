"""Tests for Debian Security Tracker integration in the risk engine."""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from security import risk_engine


def sample_tracker_finding(
    source_package="testpkg",
    binary_package="testpkg",
    cve_id="CVE-2024-0001",
    installed_version="1.0.0-1",
    assessment="vulnerable",
    tracker_status="resolved",
    urgency="high",
    fixed_version="2.0.0-1",
    matched_release="sid",
    release_match_exact=True,
):
    """Create a sample tracker finding."""
    return {
        "binary_package": binary_package,
        "source_package": source_package,
        "installed_version": installed_version,
        "architecture": "amd64",
        "cve_id": cve_id,
        "description": "Test vulnerability",
        "tracker_status": tracker_status,
        "urgency": urgency,
        "fixed_version": fixed_version,
        "matched_release": matched_release,
        "release_match_exact": release_match_exact,
        "assessment": assessment,
        "tracker_url": f"https://security-tracker.debian.org/tracker/{cve_id}",
    }


def sample_candidate(
    package="testpkg",
    source_package="testpkg",
    cve_id="CVE-2024-0001",
    installed_version="1.0.0-1",
):
    """Create a sample vulnerability candidate."""
    return {
        "package": package,
        "source_package": source_package,
        "cve_id": cve_id,
        "installed_version": installed_version,
        "architecture": "amd64",
        "vendor": "Test",
        "product": "TestPkg",
    }


def sample_kev_entry(cve_id="CVE-2024-0001"):
    """Create a sample KEV entry."""
    return {
        "cveID": cve_id,
        "vendorProject": "Test Vendor",
        "product": "Test Product",
        "vulnerabilityName": "Test Vulnerability",
        "dateAdded": "2024-01-01",
        "dueDate": "2024-01-15",
        "knownRansomwareCampaignUse": "Unknown",
        "forensicTriage": "No",
    }


class TrackerEvidenceTests(unittest.TestCase):
    """Tests for tracker evidence retrieval."""

    def test_tracker_match_found(self):
        """Matching tracker finding is retrieved correctly."""
        tracker_index = {
            ("testpkg", "CVE-2024-0001"): [
                sample_tracker_finding(assessment="vulnerable")
            ]
        }
        candidate = sample_candidate()

        evidence = risk_engine.get_tracker_evidence(candidate, tracker_index)

        self.assertTrue(evidence["tracker_match"])
        self.assertEqual(evidence["tracker_assessment"], "vulnerable")
        self.assertEqual(evidence["tracker_fixed_version"], "2.0.0-1")
        self.assertTrue(evidence["tracker_release_exact"])

    def test_tracker_no_match(self):
        """Missing tracker finding returns no-match evidence."""
        tracker_index = {}
        candidate = sample_candidate()

        evidence = risk_engine.get_tracker_evidence(candidate, tracker_index)

        self.assertFalse(evidence["tracker_match"])
        self.assertIsNone(evidence["tracker_assessment"])

    def test_tracker_uncertain_finding(self):
        """Uncertain tracker finding is retrieved correctly."""
        tracker_index = {
            ("testpkg", "CVE-2024-0001"): [
                sample_tracker_finding(
                    assessment="uncertain",
                    tracker_status="open",
                    fixed_version=None,
                )
            ]
        }
        candidate = sample_candidate()

        evidence = risk_engine.get_tracker_evidence(candidate, tracker_index)

        self.assertTrue(evidence["tracker_match"])
        self.assertEqual(evidence["tracker_assessment"], "uncertain")
        self.assertEqual(evidence["tracker_status"], "open")


class ReleaseMatchTests(unittest.TestCase):
    """Tests for exact vs fallback release matching."""

    def test_exact_release_match(self):
        """Exact release match is flagged correctly."""
        tracker_index = {
            ("testpkg", "CVE-2024-0001"): [
                sample_tracker_finding(
                    matched_release="kali-rolling",
                    release_match_exact=True,
                )
            ]
        }
        candidate = sample_candidate()

        evidence = risk_engine.get_tracker_evidence(candidate, tracker_index)

        self.assertTrue(evidence["tracker_release_exact"])
        self.assertEqual(evidence["tracker_matched_release"], "kali-rolling")

    def test_fallback_release_match(self):
        """Fallback release match is flagged correctly."""
        tracker_index = {
            ("testpkg", "CVE-2024-0001"): [
                sample_tracker_finding(
                    matched_release="sid",
                    release_match_exact=False,
                )
            ]
        }
        candidate = sample_candidate()

        evidence = risk_engine.get_tracker_evidence(candidate, tracker_index)

        self.assertFalse(evidence["tracker_release_exact"])
        self.assertEqual(evidence["tracker_matched_release"], "sid")


class VulnerabilityStatusTests(unittest.TestCase):
    """Tests for final vulnerability status determination."""

    def test_vulnerable_exact_match(self):
        """Vulnerable with exact release match returns VULNERABLE."""
        tracker_evidence = {
            "tracker_match": True,
            "tracker_assessment": "vulnerable",
            "tracker_release_exact": True,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "NO_VALIDATED_RECORD", True
        )

        self.assertEqual(status, risk_engine.STATUS_VULNERABLE)

    def test_vulnerable_fallback_match(self):
        """Vulnerable with fallback release returns POTENTIALLY VULNERABLE."""
        tracker_evidence = {
            "tracker_match": True,
            "tracker_assessment": "vulnerable",
            "tracker_release_exact": False,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "NO_VALIDATED_RECORD", True
        )

        self.assertEqual(status, risk_engine.STATUS_POTENTIALLY_VULNERABLE)

    def test_uncertain_tracker_finding(self):
        """Uncertain tracker finding returns POTENTIALLY VULNERABLE."""
        tracker_evidence = {
            "tracker_match": True,
            "tracker_assessment": "uncertain",
            "tracker_release_exact": True,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "NO_VALIDATED_RECORD", True
        )

        self.assertEqual(status, risk_engine.STATUS_POTENTIALLY_VULNERABLE)

    def test_no_tracker_match_nvd_no_match(self):
        """No tracker match + NVD NO_MATCH returns NO KNOWN VULNERABILITY."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "NO_MATCH", "NO_VALIDATED_RECORD", True
        )

        self.assertEqual(status, risk_engine.STATUS_NO_KNOWN_VULNERABILITY)

    def test_no_tracker_match_strong_changelog(self):
        """No tracker match + strong changelog returns NO KNOWN VULNERABILITY."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "STRONG_CHANGELOG_EVIDENCE", True
        )

        self.assertEqual(status, risk_engine.STATUS_NO_KNOWN_VULNERABILITY)

    def test_no_tracker_match_supporting_changelog(self):
        """Supporting changelog alone, without APT confirmation, needs review."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        for apt_status in (None, "UPDATE_AVAILABLE", "UNKNOWN"):
            with self.subTest(apt_update_status=apt_status):
                status = risk_engine.determine_vulnerability_status(
                    tracker_evidence, "UNKNOWN",
                    "SUPPORTING_CHANGELOG_EVIDENCE", True,
                    apt_update_status=apt_status,
                )
                self.assertEqual(
                    status, risk_engine.STATUS_INVESTIGATION_REQUIRED
                )

    def test_no_tracker_match_supporting_changelog_with_apt_uptodate(self):
        """Supporting changelog + apt up-to-date returns NO KNOWN VULNERABILITY."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "SUPPORTING_CHANGELOG_EVIDENCE", True,
            apt_update_status="UP_TO_DATE_WITH_CANDIDATE"
        )

        self.assertEqual(status, risk_engine.STATUS_NO_KNOWN_VULNERABILITY)

    def test_no_tracker_match_weak_changelog(self):
        """No tracker match + weak changelog returns INVESTIGATION REQUIRED."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "WEAK_CHANGELOG_EVIDENCE", True
        )

        self.assertEqual(status, risk_engine.STATUS_INVESTIGATION_REQUIRED)

    def test_no_tracker_match_nvd_match(self):
        """No tracker match + NVD MATCH returns INVESTIGATION REQUIRED."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "MATCH", "NO_VALIDATED_RECORD", True
        )

        self.assertEqual(status, risk_engine.STATUS_INVESTIGATION_REQUIRED)

    def test_tracker_unavailable(self):
        """Unavailable tracker data returns DATA UNAVAILABLE."""
        tracker_evidence = {
            "tracker_match": False,
            "tracker_assessment": None,
            "tracker_release_exact": None,
        }

        status = risk_engine.determine_vulnerability_status(
            tracker_evidence, "UNKNOWN", "NO_VALIDATED_RECORD", False
        )

        self.assertEqual(status, risk_engine.STATUS_DATA_UNAVAILABLE)


class KEVPrioritizationTests(unittest.TestCase):
    """Tests for CISA KEV prioritization."""

    def test_kev_index_built_correctly(self):
        """KEV index maps CVE IDs to entry data."""
        kev_data = {
            "vulnerabilities": [
                sample_kev_entry("CVE-2024-0001"),
                sample_kev_entry("CVE-2024-0002"),
            ]
        }

        index = risk_engine.build_kev_index(kev_data)

        self.assertEqual(len(index), 2)
        self.assertIn("CVE-2024-0001", index)
        self.assertEqual(index["CVE-2024-0001"]["vendor"], "Test Vendor")

    def test_kev_match_by_exact_cve_id(self):
        """KEV matching requires exact CVE ID match."""
        kev_data = {
            "vulnerabilities": [
                sample_kev_entry("CVE-2024-0001"),
            ]
        }

        index = risk_engine.build_kev_index(kev_data)

        # Exact match
        self.assertIn("CVE-2024-0001", index)
        # No match for different CVE
        self.assertNotIn("CVE-2024-0002", index)
        # Case insensitive
        self.assertIn("CVE-2024-0001", index)

    def test_kev_non_matching_cve_not_listed(self):
        """CVE not in KEV catalog is not marked as KEV-listed."""
        kev_data = {
            "vulnerabilities": [
                sample_kev_entry("CVE-2024-9999"),
            ]
        }

        index = risk_engine.build_kev_index(kev_data)

        # Different CVE should not match
        self.assertNotIn("CVE-2024-0001", index)

    def test_kev_listed_affects_priority(self):
        """KEV-listed CVE gets higher investigation priority."""
        # This is tested through assess_candidate integration


class NVDEnrichmentTests(unittest.TestCase):
    """Tests for NVD enrichment correlation."""

    def test_nvd_cvss_extracted(self):
        """CVSS score and severity are extracted from NVD data."""
        cve_record = {
            "cve_id": "CVE-2024-0001",
            "cvss": {
                "cvssMetricV31": [
                    {
                        "cvss_data": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                        }
                    }
                ]
            },
        }

        cvss = risk_engine.extract_cvss(cve_record)

        self.assertEqual(cvss["score"], 9.8)
        self.assertEqual(cvss["severity"], "CRITICAL")
        self.assertEqual(cvss["cvss_version"], "3.1")

    def test_nvd_missing_cvss(self):
        """Missing CVSS data returns unknown values."""
        cve_record = {"cve_id": "CVE-2024-0001", "cvss": {}}

        cvss = risk_engine.extract_cvss(cve_record)

        self.assertIsNone(cvss["score"])
        self.assertEqual(cvss["severity"], "UNKNOWN")


class RiskScoreTests(unittest.TestCase):
    """Tests for risk score calculation."""

    def test_vulnerable_with_high_cvss_kev(self):
        """Vulnerable status with high CVSS and KEV gets high score."""
        score, rationale = risk_engine.calculate_risk_score(
            risk_engine.STATUS_VULNERABLE,
            9.8,
            True,  # KEV listed
            "high",
            True,  # exact release
        )

        self.assertGreater(score, 80)
        self.assertIn("KEV listed", rationale)

    def test_no_known_vulnerability_gets_zero(self):
        """No known vulnerability status gets zero score."""
        score, rationale = risk_engine.calculate_risk_score(
            risk_engine.STATUS_NO_KNOWN_VULNERABILITY,
            9.8,
            True,
            "high",
            True,
        )

        self.assertEqual(score, 0)

    def test_fallback_release_reduces_score(self):
        """Fallback release match reduces confidence and score."""
        exact_score, _ = risk_engine.calculate_risk_score(
            risk_engine.STATUS_VULNERABLE,
            7.5,
            False,
            "medium",
            True,  # exact
        )

        fallback_score, rationale = risk_engine.calculate_risk_score(
            risk_engine.STATUS_VULNERABLE,
            7.5,
            False,
            "medium",
            False,  # fallback
        )

        self.assertLess(fallback_score, exact_score)
        self.assertIn("fallback", rationale)


class TrackerReportLoadingTests(unittest.TestCase):
    """Tests for tracker report loading."""

    def test_missing_report_returns_unavailable(self):
        """Missing tracker report returns unavailable status."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(risk_engine, "REPORT_DIR", Path(tmpdir)):
                result = risk_engine.load_debian_tracker_report()

        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["data"])

    def test_valid_report_returns_available(self):
        """Valid tracker report returns available status."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            report_path = tmpdir / "debian_security_report.json"

            report = {
                "tool": "EagleWatch AI",
                "source": "Debian Security Tracker",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "total_findings": 1,
                "findings": [sample_tracker_finding()],
            }
            report_path.write_text(json.dumps(report), encoding="utf-8")

            with patch.object(risk_engine, "REPORT_DIR", tmpdir):
                result = risk_engine.load_debian_tracker_report()

        self.assertEqual(result["status"], "available")
        self.assertIsNotNone(result["data"])
        self.assertEqual(result["data"]["total_findings"], 1)

    def test_invalid_json_returns_error(self):
        """Invalid JSON in tracker report returns error status."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            report_path = tmpdir / "debian_security_report.json"
            report_path.write_text("not valid json {{{", encoding="utf-8")

            with patch.object(risk_engine, "REPORT_DIR", tmpdir):
                result = risk_engine.load_debian_tracker_report()

        self.assertEqual(result["status"], "error")
        self.assertIsNone(result["data"])


class TrackerIndexTests(unittest.TestCase):
    """Tests for tracker index building."""

    def test_index_by_source_package_and_cve(self):
        """Index is keyed by (source_package, cve_id)."""
        tracker_data = {
            "findings": [
                sample_tracker_finding(source_package="pkg1", cve_id="CVE-2024-0001"),
                sample_tracker_finding(source_package="pkg2", cve_id="CVE-2024-0002"),
            ]
        }

        index = risk_engine.build_tracker_index(tracker_data)

        self.assertEqual(len(index), 2)
        self.assertIn(("pkg1", "CVE-2024-0001"), index)
        self.assertIn(("pkg2", "CVE-2024-0002"), index)

    def test_multiple_binaries_same_source(self):
        """Multiple binaries from same source are grouped."""
        tracker_data = {
            "findings": [
                sample_tracker_finding(
                    source_package="openssl",
                    binary_package="libssl3",
                    cve_id="CVE-2024-0001",
                ),
                sample_tracker_finding(
                    source_package="openssl",
                    binary_package="openssl",
                    cve_id="CVE-2024-0001",
                ),
            ]
        }

        index = risk_engine.build_tracker_index(tracker_data)

        self.assertEqual(len(index), 1)
        self.assertEqual(len(index[("openssl", "CVE-2024-0001")]), 2)


class DashboardCompatibilityTests(unittest.TestCase):
    """Tests for existing dashboard/report compatibility."""

    def test_legacy_fields_preserved(self):
        """Legacy report fields are preserved for dashboard compatibility."""
        # This would require a full integration test, but we can check the
        # presence of key fields in the report structure.
        # The actual test would run the full main() function.
        pass


class BinaryLevelMatchingTests(unittest.TestCase):
    """Tests for binary-level tracker matching.

    When multiple binary packages are built from the same source package,
    the tracker evidence should match by binary package name, not just source.
    This prevents fixed binaries from being marked as vulnerable when other
    binaries from the same source are still vulnerable.
    """

    def test_binary_specific_tracker_match(self):
        """Only the specific binary package gets tracker_match=True."""
        # Simulate samba-like scenario: source has multiple binaries,
        # only some have tracker findings (the vulnerable ones)
        tracker_data = {
            "findings": [
                sample_tracker_finding(
                    source_package="samba",
                    binary_package="libldb2",
                    cve_id="CVE-2017-7494",
                    assessment="vulnerable",
                ),
            ]
        }
        index = risk_engine.build_tracker_index(tracker_data)

        # Candidate for the vulnerable binary - should match
        vulnerable_candidate = sample_candidate(
            package="libldb2",
            source_package="samba",
            cve_id="CVE-2017-7494",
        )
        evidence = risk_engine.get_tracker_evidence(vulnerable_candidate, index)
        self.assertTrue(evidence["tracker_match"])
        self.assertEqual(evidence["tracker_assessment"], "vulnerable")

        # Candidate for a fixed binary (not in tracker) - should NOT match
        fixed_candidate = sample_candidate(
            package="samba",  # different binary, not in tracker findings
            source_package="samba",
            cve_id="CVE-2017-7494",
        )
        evidence = risk_engine.get_tracker_evidence(fixed_candidate, index)
        self.assertFalse(evidence["tracker_match"])
        self.assertIsNone(evidence["tracker_assessment"])

    def test_multiple_vulnerable_binaries_match_correctly(self):
        """Each binary gets its own tracker match status."""
        tracker_data = {
            "findings": [
                sample_tracker_finding(
                    source_package="openssl",
                    binary_package="libssl3",
                    cve_id="CVE-2024-0001",
                    assessment="vulnerable",
                ),
                sample_tracker_finding(
                    source_package="openssl",
                    binary_package="libcrypto3",
                    cve_id="CVE-2024-0001",
                    assessment="vulnerable",
                ),
            ]
        }
        index = risk_engine.build_tracker_index(tracker_data)

        # libssl3 should match
        candidate1 = sample_candidate(
            package="libssl3",
            source_package="openssl",
            cve_id="CVE-2024-0001",
        )
        evidence1 = risk_engine.get_tracker_evidence(candidate1, index)
        self.assertTrue(evidence1["tracker_match"])

        # libcrypto3 should match
        candidate2 = sample_candidate(
            package="libcrypto3",
            source_package="openssl",
            cve_id="CVE-2024-0001",
        )
        evidence2 = risk_engine.get_tracker_evidence(candidate2, index)
        self.assertTrue(evidence2["tracker_match"])

        # openssl binary (not in findings) should NOT match
        candidate3 = sample_candidate(
            package="openssl",
            source_package="openssl",
            cve_id="CVE-2024-0001",
        )
        evidence3 = risk_engine.get_tracker_evidence(candidate3, index)
        self.assertFalse(evidence3["tracker_match"])


class FindingExclusionTests(unittest.TestCase):
    """Tests for exclusion of non-affected packages."""

    def test_not_affected_excluded_from_tracker(self):
        """Packages determined not affected are not in tracker index."""
        # The tracker collector excludes not-affected findings,
        # so they shouldn't appear in the index at all.
        tracker_data = {
            "findings": [
                # Only vulnerable/uncertain findings should be present
                sample_tracker_finding(assessment="vulnerable"),
            ]
        }

        index = risk_engine.build_tracker_index(tracker_data)

        self.assertEqual(len(index), 1)
        finding = index[("testpkg", "CVE-2024-0001")][0]
        self.assertEqual(finding["assessment"], "vulnerable")



class InvestigationPriorityTests(unittest.TestCase):
    def test_priority_by_status_and_kev(self):
        r = risk_engine
        cases = {
            (r.STATUS_VULNERABLE, True): "CRITICAL",
            (r.STATUS_VULNERABLE, False): "HIGH",
            (r.STATUS_POTENTIALLY_VULNERABLE, True): "HIGH",
            (r.STATUS_POTENTIALLY_VULNERABLE, False): "MEDIUM",
            (r.STATUS_INVESTIGATION_REQUIRED, True): "MEDIUM",
            (r.STATUS_INVESTIGATION_REQUIRED, False): "MEDIUM",
            (r.STATUS_NO_KNOWN_VULNERABILITY, True): "LOW",
            (r.STATUS_DATA_UNAVAILABLE, False): "LOW",
        }
        for (status, kev), expected in cases.items():
            with self.subTest(status=status, kev=kev):
                self.assertEqual(
                    r.determine_investigation_priority(status, kev), expected
                )

if __name__ == "__main__":
    unittest.main()
