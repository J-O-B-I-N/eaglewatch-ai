import copy
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard.app import COMPACT_ASSESSMENT_FIELDS, app

TEMPLATE = (
    Path(__file__).resolve().parents[1] / "dashboard/templates/index.html"
).read_text(encoding="utf-8")


def assessment(**changes):
    return {
        "package": "demo", "source_package": "demo-source",
        "cve_id": "CVE-2026-0001", "installed_version": "1.0-1",
        "vulnerability_status": "INVESTIGATION REQUIRED",
        "investigation_priority": "MEDIUM",
        "nvd_version_assessment": "UNKNOWN", "overall_assessment": "UNKNOWN",
        "confirmed_vulnerable": False, "reason": "Long explanation.",
        "unresolved_conditions": [{"criteria": "cpe:2.3:o:demo"}],
        **changes,
    }


REPORTS = {
    "risk_report.json": {"assessments": [
        assessment(),
        assessment(package="<b>risky</b>", overall_assessment="PARTIAL_MATCH"),
        assessment(cve_id="CVE-2026-0002", confirmed_vulnerable=True),
        assessment(cve_id="CVE-2026-0003", confirmed_fixed=True),
        {"package": "older-record"},
    ]},
    "system_report.json": {"security_analysis": {"alerts": [
        {"type": "HIGH_CPU", "severity": "WARNING", "process": "demo"},
    ]}},
    "combined_cyber_news_report.json": {"articles": [
        {"title": "News", "source": "Test", "url": "https://example.com/a"},
    ]},
}


class CompactDashboardApiTests(unittest.TestCase):
    def get(self, path, reports=REPORTS):
        with patch(
            "dashboard.app.load_json",
            side_effect=lambda name, default=None: copy.deepcopy(
                reports.get(name, {})
            ),
        ):
            response = app.test_client().get(path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return response.get_json()

    def test_original_response_keeps_every_assessment_field(self):
        self.assertEqual(
            self.get("/api/dashboard")["assessments"],
            REPORTS["risk_report.json"]["assessments"],
        )

    def test_other_view_values_return_the_original_response(self):
        original = self.get("/api/dashboard")
        for query in ("?view=", "?view=full", "?view=COMPACT", "?other=compact"):
            with self.subTest(query=query):
                self.assertEqual(self.get("/api/dashboard" + query), original)

    def test_compact_response_only_shortens_assessments(self):
        original = self.get("/api/dashboard")
        compact = self.get("/api/dashboard?view=compact")
        self.assertEqual(compact.keys(), original.keys())

        full_records = original.pop("assessments")
        compact_records = compact.pop("assessments")
        self.assertEqual(compact, original)
        self.assertEqual(compact_records, [
            {key: value for key, value in record.items()
             if key in COMPACT_ASSESSMENT_FIELDS}
            for record in full_records
        ])
        self.assertNotIn("reason", compact_records[0])
        self.assertEqual(compact_records[-1], {"package": "older-record"})

    def test_compact_response_handles_missing_and_malformed_reports(self):
        self.assertEqual(
            self.get("/api/dashboard?view=compact", {})["assessments"], []
        )
        malformed = {"risk_report.json": {"assessments": [None, "text"]}}
        self.assertEqual(
            self.get("/api/dashboard?view=compact", malformed)["assessments"],
            [None, "text"],
        )

    def chart_function(self):
        # Include statusLabels and getStatusInfo helper which precede updateAssessmentChart
        start = TEMPLATE.index("    // Map technical status")
        end = TEMPLATE.index("    async function generateSecurityBriefing(", start)
        return TEMPLATE[start:end]

    def test_page_uses_compact_view_with_every_field_it_reads(self):
        self.assertIn('fetch("/api/dashboard?view=compact"', TEMPLATE)
        self.assertNotIn('fetch("/api/dashboard"', TEMPLATE)
        # Only the chart function may read assessments during a refresh.
        self.assertEqual(TEMPLATE.count("data.assessments)"), 1)
        used = set(re.findall(r"\bitem\.(\w+)", self.chart_function()))
        self.assertTrue(used)
        self.assertLessEqual(used, set(COMPACT_ASSESSMENT_FIELDS))

    @unittest.skipUnless(shutil.which("node"), "Node.js is needed")
    def test_page_shows_the_same_assessments_from_either_response(self):
        escape = TEMPLATE[
            TEMPLATE.index("    function escapeHTML("):
            TEMPLATE.index("    function getNewsCategory(")
        ]
        script = escape + self.chart_function() + """
function render(records) {
    const nodes = {};
    global.document = { getElementById: id => nodes[id] ??= {
        style: {}, attributes: {},
        setAttribute(name, value) { this.attributes[name] = value; }
    } };
    updateAssessmentChart(records);
    return nodes;
}
console.log(JSON.stringify(INPUT.map(render)));
""".replace("INPUT", json.dumps([
            self.get("/api/dashboard")["assessments"],
            self.get("/api/dashboard?view=compact")["assessments"],
        ]))
        result = subprocess.run(
            [shutil.which("node"), "-e", script],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        full, compact = json.loads(result.stdout)
        self.assertEqual(compact, full)
        # Check for simplified aria-label
        self.assertIn(
            "items checked",
            compact["assessmentDonut"]["attributes"]["aria-label"],
        )
        self.assertIn(
            "CVE-2026-0002", compact["assessmentDetailsBody"]["innerHTML"]
        )


if __name__ == "__main__":
    unittest.main()
