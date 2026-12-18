"""Tests for the Debian Security Tracker collector."""

import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

import requests

from intelligence import auto_update, debian_security_collector


def sample_inventory(*packages):
    """Build a minimal software inventory structure."""
    return {
        "tool": "EagleWatch AI",
        "source": "Test inventory",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_packages": len(packages),
        "software": list(packages),
    }


def sample_package(name, version, source=None, arch="amd64"):
    """Create a package record."""
    return {
        "name": name,
        "version": version,
        "source_package": source or name,
        "architecture": arch,
    }


def sample_tracker_data(**source_packages):
    """Build tracker data with source packages and their CVEs."""
    return source_packages


def sample_cve(
    description="Test vulnerability",
    scope="local",
    releases=None,
):
    """Build a CVE record for tracker data."""
    return {
        "description": description,
        "scope": scope,
        "releases": releases or {},
    }


def sample_release(status="open", fixed_version="", urgency="medium"):
    """Build a release record within a CVE."""
    return {
        "status": status,
        "fixed_version": fixed_version,
        "urgency": urgency,
        "repositories": {},
    }


class TrackerRetrievalTests(unittest.TestCase):
    """Tests for successful tracker retrieval."""

    def test_successful_fetch_returns_dict(self):
        """Verify tracker data is returned as a dict on success."""
        mock_response = MagicMock()
        mock_response.json.return_value = {"test-pkg": {}}
        mock_response.raise_for_status = MagicMock()

        with patch.object(requests, "get", return_value=mock_response):
            # Clear cache
            debian_security_collector._TRACKER_CACHE = None
            debian_security_collector._TRACKER_CACHE_TIME = None

            result = debian_security_collector.fetch_tracker_data()
            self.assertIsInstance(result, dict)
            self.assertIn("test-pkg", result)

    def test_cache_avoids_repeat_requests(self):
        """Verify caching prevents duplicate network requests."""
        mock_response = MagicMock()
        mock_response.json.return_value = {"cached-pkg": {}}
        mock_response.raise_for_status = MagicMock()

        with patch.object(requests, "get", return_value=mock_response) as mock_get:
            debian_security_collector._TRACKER_CACHE = None
            debian_security_collector._TRACKER_CACHE_TIME = None

            # First call
            debian_security_collector.fetch_tracker_data()
            # Second call should use cache
            debian_security_collector.fetch_tracker_data()

            self.assertEqual(mock_get.call_count, 1)

    def test_force_refresh_bypasses_cache(self):
        """Verify force_refresh fetches fresh data."""
        mock_response = MagicMock()
        mock_response.json.return_value = {"fresh-pkg": {}}
        mock_response.raise_for_status = MagicMock()

        with patch.object(requests, "get", return_value=mock_response) as mock_get:
            debian_security_collector._TRACKER_CACHE = {"old": {}}
            debian_security_collector._TRACKER_CACHE_TIME = datetime.now(timezone.utc)

            result = debian_security_collector.fetch_tracker_data(force_refresh=True)

            self.assertEqual(mock_get.call_count, 1)
            self.assertIn("fresh-pkg", result)


class SourcePackageMatchingTests(unittest.TestCase):
    """Tests for matching installed packages by source package name."""

    def test_matches_by_source_package_name(self):
        """Packages are matched by their source package name."""
        tracker = sample_tracker_data(
            openssl={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("libssl3", "3.0.0", source="openssl")]

        findings, checked = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_package"], "openssl")
        self.assertEqual(findings[0]["binary_package"], "libssl3")

    def test_multiple_binaries_from_same_source(self):
        """Multiple binary packages from same source get separate findings."""
        tracker = sample_tracker_data(
            openssl={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [
            sample_package("libssl3", "3.0.0", source="openssl"),
            sample_package("openssl", "3.0.0", source="openssl"),
        ]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 2)
        binary_names = {f["binary_package"] for f in findings}
        self.assertEqual(binary_names, {"libssl3", "openssl"})

    def test_unmatched_source_package_produces_no_finding(self):
        """Packages not in tracker data produce no findings."""
        tracker = sample_tracker_data(
            unrelated={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("my-package", "1.0.0", source="my-package")]

        findings, checked = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)
        self.assertEqual(checked, 1)  # Still counted as checked


class FixedVersionComparisonTests(unittest.TestCase):
    """Tests for version comparison against fixed versions."""

    def test_older_than_fixed_is_vulnerable(self):
        """Installed version older than fixed version is vulnerable."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.9.0-1", source="testpkg")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["assessment"], "vulnerable")

    def test_equal_to_fixed_is_not_vulnerable(self):
        """Installed version equal to fixed version is not vulnerable."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "2.0.0-1", source="testpkg")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)

    def test_newer_than_fixed_is_not_vulnerable(self):
        """Installed version newer than fixed version is not vulnerable."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "2.1.0-1", source="testpkg")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)


class MultipleCVETests(unittest.TestCase):
    """Tests for packages with multiple CVEs."""

    def test_multiple_cves_for_one_package(self):
        """Multiple CVEs for one package produce multiple findings."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    description="First vulnerability",
                    releases={"sid": sample_release(status="open")},
                ),
                "CVE-2024-0002": sample_cve(
                    description="Second vulnerability",
                    releases={"sid": sample_release(status="open")},
                ),
                "CVE-2024-0003": sample_cve(
                    description="Third vulnerability",
                    releases={"sid": sample_release(status="open")},
                ),
            }
        )
        software = [sample_package("testpkg", "1.0.0-1", source="testpkg")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 3)
        cve_ids = {f["cve_id"] for f in findings}
        self.assertEqual(
            cve_ids,
            {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"},
        )

    def test_mixed_vulnerable_and_fixed(self):
        """Package with both vulnerable and fixed CVEs."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="1.5.0-1",
                        )
                    }
                ),
                "CVE-2024-0002": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                ),
            }
        )
        # Version 1.6.0 is after 1.5.0 but before 2.0.0
        software = [sample_package("testpkg", "1.6.0-1", source="testpkg")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        # Should only have CVE-2024-0002 (still vulnerable)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve_id"], "CVE-2024-0002")
        self.assertEqual(findings[0]["assessment"], "vulnerable")


class MissingTrackerRecordTests(unittest.TestCase):
    """Tests for handling missing tracker records."""

    def test_package_not_in_tracker(self):
        """Package not in tracker produces no findings."""
        tracker = sample_tracker_data()  # Empty
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, checked = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)
        self.assertEqual(checked, 1)

    def test_cve_without_matching_release(self):
        """CVE without data for the target release is skipped."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"buster": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "nonexistent"
        )

        # Should fall back to sid, trixie, bookworm — none match
        self.assertEqual(len(findings), 0)

    def test_fallback_release_matching(self):
        """Collector falls back through release candidates."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"bookworm": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        # Request "kali-rolling" which won't match, but bookworm is a fallback
        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "kali-rolling"
        )

        # Should fall back through sid, trixie to bookworm
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["matched_release"], "bookworm")


class ReleaseMatchingTests(unittest.TestCase):
    """Tests for exact vs fallback release matching."""

    def test_exact_match_sets_flag_true(self):
        """Exact distribution match sets release_match_exact to True."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["matched_release"], "sid")
        self.assertTrue(findings[0]["release_match_exact"])

    def test_fallback_match_sets_flag_false(self):
        """Fallback release match sets release_match_exact to False."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        # kali-rolling is not in releases, should fall back to sid
        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "kali-rolling"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["matched_release"], "sid")
        self.assertFalse(findings[0]["release_match_exact"])

    def test_fallback_prefers_sid_over_older_releases(self):
        """Fallback order prefers sid, then trixie, then bookworm."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "trixie": sample_release(status="open"),
                        "bookworm": sample_release(status="open"),
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "unknown-distro"
        )

        # Should prefer trixie over bookworm (sid not available)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["matched_release"], "trixie")
        self.assertFalse(findings[0]["release_match_exact"])


class FindingExclusionTests(unittest.TestCase):
    """Tests for exclusion of findings not affecting the installed version."""

    def test_resolved_zero_excluded_from_findings(self):
        """CVE with fixed_version '0' (not affected) produces no finding."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="0",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)

    def test_installed_equal_to_fixed_excluded(self):
        """Package at fixed version is excluded from findings."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "2.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)

    def test_installed_newer_than_fixed_excluded(self):
        """Package newer than fixed version is excluded from findings."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "3.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)

    def test_installed_older_than_fixed_included(self):
        """Package older than fixed version is included as vulnerable."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="2.0.0-1",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["assessment"], "vulnerable")

    def test_open_no_fix_included_as_uncertain(self):
        """Open CVE without fixed version is included as uncertain."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(status="open", fixed_version="")
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["assessment"], "uncertain")

    def test_mixed_cves_filters_correctly(self):
        """Multiple CVEs: only affected/uncertain are included."""
        tracker = sample_tracker_data(
            testpkg={
                # Should be excluded (not affected)
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(status="resolved", fixed_version="0")
                    }
                ),
                # Should be excluded (already fixed)
                "CVE-2024-0002": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved", fixed_version="1.0.0-1"
                        )
                    }
                ),
                # Should be included (vulnerable)
                "CVE-2024-0003": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved", fixed_version="3.0.0-1"
                        )
                    }
                ),
                # Should be included (uncertain)
                "CVE-2024-0004": sample_cve(
                    releases={"sid": sample_release(status="open", fixed_version="")}
                ),
            }
        )
        software = [sample_package("testpkg", "2.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 2)
        cve_ids = {f["cve_id"] for f in findings}
        self.assertEqual(cve_ids, {"CVE-2024-0003", "CVE-2024-0004"})

        assessments = {f["cve_id"]: f["assessment"] for f in findings}
        self.assertEqual(assessments["CVE-2024-0003"], "vulnerable")
        self.assertEqual(assessments["CVE-2024-0004"], "uncertain")


class NetworkFailureTests(unittest.TestCase):
    """Tests for network failure handling."""

    def test_connection_error_raises(self):
        """Connection errors propagate as RuntimeError."""
        with patch.object(
            requests, "get", side_effect=requests.ConnectionError("Network down")
        ):
            debian_security_collector._TRACKER_CACHE = None
            debian_security_collector._TRACKER_CACHE_TIME = None

            with self.assertRaises(requests.RequestException):
                debian_security_collector.fetch_tracker_data()

    def test_timeout_raises(self):
        """Timeout errors propagate."""
        with patch.object(
            requests, "get", side_effect=requests.Timeout("Timed out")
        ):
            debian_security_collector._TRACKER_CACHE = None
            debian_security_collector._TRACKER_CACHE_TIME = None

            with self.assertRaises(requests.RequestException):
                debian_security_collector.fetch_tracker_data()

    def test_http_error_raises(self):
        """HTTP errors (4xx, 5xx) propagate."""
        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = requests.HTTPError("500 Server Error")

        with patch.object(requests, "get", return_value=mock_response):
            debian_security_collector._TRACKER_CACHE = None
            debian_security_collector._TRACKER_CACHE_TIME = None

            with self.assertRaises(requests.RequestException):
                debian_security_collector.fetch_tracker_data()

    def test_collection_fails_gracefully_on_network_error(self):
        """Full collection raises RuntimeError, not clean result."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            inventory_file = tmpdir / "software_inventory.json"
            output_file = tmpdir / "debian_security_report.json"

            # Write valid inventory
            inventory_file.write_text(
                json.dumps(sample_inventory(sample_package("test", "1.0"))),
                encoding="utf-8",
            )

            with (
                patch.object(
                    debian_security_collector, "INVENTORY_FILE", inventory_file
                ),
                patch.object(debian_security_collector, "OUTPUT_FILE", output_file),
                patch.object(debian_security_collector, "REPORT_DIR", tmpdir),
                patch.object(
                    requests, "get", side_effect=requests.ConnectionError("fail")
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                debian_security_collector._TRACKER_CACHE = None
                debian_security_collector._TRACKER_CACHE_TIME = None

                with self.assertRaises(RuntimeError) as ctx:
                    debian_security_collector.collect_debian_security()

                self.assertIn("Failed to retrieve", str(ctx.exception))
                # Output file should not exist (no false clean result)
                self.assertFalse(output_file.exists())


class InvalidVersionTests(unittest.TestCase):
    """Tests for invalid or missing version information."""

    def test_empty_installed_version_skipped(self):
        """Package with empty version is skipped."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [{"name": "testpkg", "version": "", "source_package": "testpkg"}]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 0)

    def test_malformed_fixed_version_produces_uncertain(self):
        """Malformed fixed version results in uncertain assessment."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(
                            status="resolved",
                            fixed_version="not-a-valid-version!!!",
                        )
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        # Mock compare_versions to raise ValueError for invalid version
        with patch.object(
            debian_security_collector,
            "compare_versions",
            side_effect=ValueError("Invalid version"),
        ):
            findings, _ = debian_security_collector.match_vulnerabilities(
                tracker, software, "sid"
            )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["assessment"], "uncertain")

    def test_undetermined_status_produces_uncertain(self):
        """CVE with undetermined status results in uncertain assessment."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={
                        "sid": sample_release(status="undetermined")
                    }
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        findings, _ = debian_security_collector.match_vulnerabilities(
            tracker, software, "sid"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["assessment"], "uncertain")


class ReportValidationTests(unittest.TestCase):
    """Tests for report structure and pipeline validation."""

    def run_collection(self, tracker_data, software):
        """Helper to run collection with mocked data."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            inventory_file = tmpdir / "software_inventory.json"
            output_file = tmpdir / "debian_security_report.json"

            inventory_file.write_text(
                json.dumps(sample_inventory(*software)),
                encoding="utf-8",
            )

            mock_response = MagicMock()
            mock_response.json.return_value = tracker_data
            mock_response.raise_for_status = MagicMock()

            with (
                patch.object(
                    debian_security_collector, "INVENTORY_FILE", inventory_file
                ),
                patch.object(debian_security_collector, "OUTPUT_FILE", output_file),
                patch.object(debian_security_collector, "REPORT_DIR", tmpdir),
                patch.object(requests, "get", return_value=mock_response),
                patch.object(
                    debian_security_collector,
                    "identify_distribution",
                    return_value="sid",
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                debian_security_collector._TRACKER_CACHE = None
                debian_security_collector._TRACKER_CACHE_TIME = None

                report = debian_security_collector.collect_debian_security()

                # Validate against pipeline schema
                valid, message, _ = auto_update.validate_report(
                    output_file,
                    {"module": "intelligence.debian_security_collector"},
                )

                return report, valid, message

    def test_report_passes_pipeline_validation(self):
        """Generated report passes auto_update validation."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    releases={"sid": sample_release(status="open")}
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        report, valid, message = self.run_collection(tracker, software)

        self.assertTrue(valid, message)
        self.assertEqual(report["total_findings"], 1)
        self.assertEqual(len(report["findings"]), 1)

    def test_empty_findings_passes_validation(self):
        """Report with no findings still passes validation."""
        tracker = sample_tracker_data()  # Empty
        software = [sample_package("testpkg", "1.0.0-1")]

        report, valid, message = self.run_collection(tracker, software)

        self.assertTrue(valid, message)
        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["findings"], [])

    def test_report_contains_required_fields(self):
        """Report contains all required metadata fields."""
        tracker = sample_tracker_data()
        software = [sample_package("testpkg", "1.0.0-1")]

        report, _, _ = self.run_collection(tracker, software)

        required_fields = [
            "tool",
            "source",
            "source_url",
            "collected_at",
            "distribution",
            "total_installed_packages",
            "source_packages_checked",
            "total_findings",
            "vulnerable_count",
            "uncertain_count",
            "findings",
        ]

        for field in required_fields:
            self.assertIn(field, report, f"Missing field: {field}")

    def test_finding_contains_required_fields(self):
        """Each finding contains all required fields."""
        tracker = sample_tracker_data(
            testpkg={
                "CVE-2024-0001": sample_cve(
                    description="Test vulnerability",
                    releases={
                        "sid": sample_release(
                            status="open",
                            urgency="high",
                        )
                    },
                )
            }
        )
        software = [sample_package("testpkg", "1.0.0-1")]

        report, _, _ = self.run_collection(tracker, software)

        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]

        required_fields = [
            "binary_package",
            "source_package",
            "installed_version",
            "architecture",
            "cve_id",
            "description",
            "tracker_status",
            "urgency",
            "fixed_version",
            "matched_release",
            "release_match_exact",
            "assessment",
            "tracker_url",
        ]

        for field in required_fields:
            self.assertIn(field, finding, f"Missing field in finding: {field}")


class VersionAffectedTests(unittest.TestCase):
    """Unit tests for version_is_affected function."""

    def test_open_no_fix_is_uncertain(self):
        """Open status with no fix is uncertain (not confirmed vulnerable).

        Without a fixed version to compare against, we cannot confirm the
        installed version is affected. This avoids false positives.
        """
        result = debian_security_collector.version_is_affected(
            "1.0.0-1", "", "open"
        )
        self.assertIsNone(result)

    def test_resolved_zero_fix_not_affected(self):
        """Resolved with fixed_version '0' means not affected in Debian.

        This is a Debian-specific convention: fixed_version "0" indicates
        the issue does not apply to this package in Debian.
        """
        result = debian_security_collector.version_is_affected(
            "1.0.0-1", "0", "resolved"
        )
        self.assertFalse(result)

    def test_undetermined_returns_none(self):
        """Undetermined status returns None (uncertain)."""
        result = debian_security_collector.version_is_affected(
            "1.0.0-1", "2.0.0-1", "undetermined"
        )
        self.assertIsNone(result)

    def test_no_fix_version_returns_none(self):
        """No fixed version (and not explicitly open) returns None."""
        result = debian_security_collector.version_is_affected(
            "1.0.0-1", "", "resolved"
        )
        self.assertIsNone(result)

    def test_older_than_fixed_returns_true(self):
        """Installed version older than fixed version is vulnerable."""
        result = debian_security_collector.version_is_affected(
            "1.0.0-1", "2.0.0-1", "resolved"
        )
        self.assertTrue(result)

    def test_equal_to_fixed_returns_false(self):
        """Installed version equal to fixed version is not affected."""
        result = debian_security_collector.version_is_affected(
            "2.0.0-1", "2.0.0-1", "resolved"
        )
        self.assertFalse(result)

    def test_newer_than_fixed_returns_false(self):
        """Installed version newer than fixed version is not affected."""
        result = debian_security_collector.version_is_affected(
            "2.1.0-1", "2.0.0-1", "resolved"
        )
        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
