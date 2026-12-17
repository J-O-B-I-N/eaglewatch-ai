import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import requests

from intelligence import auto_update, certin_collector


def utc(*parts):
    return datetime(*parts, tzinfo=timezone.utc)


def advisory_page(*advisories):
    rows = "".join(
        f'<tr><td><a href="s2cMainServlet?id={advisory_id}">{advisory_id}</a>'
        f"</td></tr><tr><td>({date})</td></tr><tr><td>{title}</td></tr>"
        for advisory_id, date, title in advisories
    )
    return f"<table>{rows}</table>"


DECEMBER = ("CIAD-2026-0064", "December 30, 2026", "December advisory")
JANUARY = ("CIAD-2027-0001", "January 04, 2027", "January advisory")


class AdvisoryYearTests(unittest.TestCase):
    def test_years_follow_the_indian_calendar(self):
        cases = (
            (utc(2026, 12, 17), [2026]),
            (utc(2026, 12, 31, 18, 29, 59), [2026]),
            (utc(2026, 12, 31, 18, 30), [2027, 2026]),  # Midnight in India
            (utc(2027, 1, 15), [2027, 2026]),
            (utc(2027, 1, 31, 18, 29, 59), [2027, 2026]),
            (utc(2027, 1, 31, 18, 30), [2027]),
            (utc(2028, 2, 29), [2028]),
        )
        for now, expected in cases:
            with self.subTest(now=now.isoformat()):
                self.assertEqual(certin_collector.advisory_years(now), expected)

    def test_current_date_is_the_default(self):
        before = datetime.now(certin_collector.IST).year
        newest = certin_collector.advisory_years()[0]
        self.assertIn(newest, (before, datetime.now(certin_collector.IST).year))


class CollectCertinTests(unittest.TestCase):
    def collect(self, now, pages):
        """Run the collector; pages maps year to HTML, a status or an error."""
        self.requested = []

        def fake_get(url, headers, timeout):
            year = int(parse_qs(urlsplit(url).query)["year"][0])
            self.requested.append(year)
            page = pages[year]
            if isinstance(page, Exception):
                raise page
            response = requests.Response()
            response.url = url
            response.encoding = "utf-8"
            response.status_code = page if isinstance(page, int) else 200
            response._content = b"" if isinstance(page, int) else page.encode()
            return response

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "certin_report.json"
            output.write_text('"previous"', encoding="utf-8")
            with (
                patch.object(certin_collector, "REPORT_DIR", Path(directory)),
                patch.object(certin_collector, "OUTPUT_FILE", output),
                patch.object(certin_collector.requests, "get", fake_get),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                try:
                    certin_collector.collect_certin(now)
                finally:
                    self.saved = json.loads(output.read_text(encoding="utf-8"))
            self.valid, self.message, _ = auto_update.validate_report(
                output, {"module": "intelligence.certin_collector"}
            )
        return self.saved

    def ids(self):
        return [item["id"] for item in self.saved["advisories"]]

    def test_normal_month_requests_only_the_current_year(self):
        report = self.collect(
            utc(2026, 12, 17), {2026: advisory_page(DECEMBER, DECEMBER)}
        )
        self.assertEqual(self.requested, [2026])
        self.assertEqual(report["advisories"], [{
            "id": "CIAD-2026-0064",
            "title": "December advisory",
            "published": "December 30, 2026",
            "source": "CERT-In",
            "region": "INDIA",
            "category": "OFFICIAL_ADVISORY",
            "verification": "OFFICIAL_SOURCE",
            "url": "https://www.cert-in.org.in/s2cMainServlet?id=CIAD-2026-0064",
        }])
        self.assertEqual(report["total_advisories"], 1)
        self.assertTrue(report["source"].endswith("year=2026"))
        self.assertTrue(self.valid, self.message)

    def test_january_combines_both_years(self):
        report = self.collect(utc(2027, 1, 5), {
            2027: advisory_page(JANUARY), 2026: advisory_page(DECEMBER),
        })
        self.assertEqual(self.ids(), ["CIAD-2027-0001", "CIAD-2026-0064"])
        self.assertEqual(report["years_collected"], [2027, 2026])
        self.assertEqual(report["years_unavailable"], [])
        self.assertTrue(self.valid, self.message)

    def test_january_survives_http_500_for_the_empty_new_year(self):
        report = self.collect(
            utc(2027, 1, 1), {2027: 500, 2026: advisory_page(DECEMBER)}
        )
        self.assertEqual(self.ids(), ["CIAD-2026-0064"])
        self.assertEqual(report["years_unavailable"], [2027])
        self.assertTrue(report["source"].endswith("year=2026"))
        self.assertTrue(self.valid, self.message)

    def test_january_survives_a_previous_year_failure(self):
        report = self.collect(utc(2027, 1, 5), {
            2027: advisory_page(JANUARY), 2026: requests.Timeout("slow"),
        })
        self.assertEqual(self.ids(), ["CIAD-2027-0001"])
        self.assertEqual(report["years_unavailable"], [2026])

    def test_total_failure_raises_and_keeps_the_previous_report(self):
        for now, pages in (
            (utc(2026, 12, 17), {2026: 500}),
            (utc(2027, 1, 5), {2027: 500, 2026: requests.Timeout("slow")}),
        ):
            with self.subTest(now=now.isoformat()):
                with self.assertRaises(requests.RequestException):
                    self.collect(now, pages)
                self.assertEqual(self.saved, "previous")


if __name__ == "__main__":
    unittest.main()
