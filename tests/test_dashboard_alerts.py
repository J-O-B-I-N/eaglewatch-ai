import json
import shutil
import subprocess
import unittest
from html import unescape
from pathlib import Path
from unittest.mock import patch

from dashboard.app import app

TEMPLATE = (
    Path(__file__).resolve().parents[1] / "dashboard/templates/index.html"
)
NOT_CONFIRMED = "External accessibility has not been confirmed."

INFO_ALERT = {
    "type": "NETWORK_EXPOSURE",
    "protocol": "UDP",
    "port": 161,
    "process": "snmpd",
    "severity": "INFO",
    "message": f"UDP socket is bound on all IPv4 interfaces. {NOT_CONFIRMED}",
}
WARNING_ALERT = {
    "type": "NETWORK_EXPOSURE",
    "protocol": "TCP",
    "port": 22,
    "process": "sshd",
    "severity": "WARNING",
    "message": f"TCP service is listening on all IPv4 interfaces. {NOT_CONFIRMED}",
}


def load_dashboard(security_analysis):
    """Return the API data and page HTML for one system report."""
    reports = {
        "system_report.json": {"security_analysis": security_analysis},
        "risk_report.json": {"assessments": [{"confirmed_vulnerable": False}]},
    }
    with patch(
        "dashboard.app.load_json",
        side_effect=lambda filename, default=None: reports.get(filename, {}),
    ):
        client = app.test_client()
        api = client.get("/api/dashboard")
        page = client.get("/")
    assert api.status_code == page.status_code == 200
    return api.get_json(), page.get_data(as_text=True)


def alert_section(page):
    start = page.index('<div class="alert-list"')
    return page[start:page.index("</section>", start)]


class DashboardAlertTests(unittest.TestCase):
    def test_info_alert_appears_with_every_field(self):
        data, page = load_dashboard({"total_alerts": 1, "alerts": [INFO_ALERT]})
        self.assertEqual(
            data["alert_details"], [{**INFO_ALERT, "port": "161"}]
        )

        section = alert_section(page)
        self.assertIn("severity-info", section)
        self.assertNotIn("severity-warning", section)
        self.assertIn('<span class="severity-badge">INFO</span>', section)
        for value in ("NETWORK_EXPOSURE", "UDP", "161", "snmpd",
                      INFO_ALERT["message"]):
            self.assertIn(value, section)

    def test_alerts_never_change_confirmed_vulnerabilities(self):
        for alerts in ([], [INFO_ALERT], [INFO_ALERT] * 5 + [WARNING_ALERT]):
            with self.subTest(alerts=len(alerts)):
                data, _ = load_dashboard({"alerts": alerts})
                self.assertEqual(data["alerts"], len(alerts))
                self.assertEqual(data["confirmed"], 0)
                self.assertEqual(data["risk_total"], 1)

    def test_warnings_come_first_and_summary_separates_severities(self):
        data, page = load_dashboard(
            {"total_alerts": 2, "alerts": [INFO_ALERT, WARNING_ALERT]}
        )
        self.assertEqual(
            [item["severity"] for item in data["alert_details"]],
            ["WARNING", "INFO"],
        )
        self.assertEqual(data["alert_summary"], "2 (1 WARNING / 1 INFO)")
        self.assertIn("<strong>2 (1 WARNING / 1 INFO)</strong>", page)

    def test_accessibility_note_is_always_shown(self):
        old_alert = {"type": "NETWORK_EXPOSURE", "message": "Old wording."}
        for analysis in ({}, {"alerts": []}, {"alerts": [old_alert]}):
            with self.subTest(analysis=analysis):
                _, page = load_dashboard(analysis)
                self.assertIn(
                    "external accessibility has not been confirmed", page
                )
                self.assertIn("not confirmed vulnerabilities", page)

    def test_older_and_malformed_fields_are_labelled(self):
        data, _ = load_dashboard({"alerts": [
            {"type": "NETWORK_EXPOSURE", "port": 22, "process": "sshd",
             "severity": "WARNING", "message": "Old wording."},
            {"type": "HIGH_CPU", "process": "demo", "pid": 1,
             "severity": "warning", "message": "Busy."},
            {"type": ["bad"], "severity": "CRITICAL", "port": True,
             "process": None, "message": " "},
            "malformed", None,
        ]})
        old, cpu, odd = data["alert_details"]
        self.assertEqual((old["protocol"], old["port"]), ("Not recorded", "22"))
        self.assertEqual(
            (cpu["severity"], cpu["protocol"], cpu["port"]),
            ("WARNING", "Not applicable", "Not applicable"),
        )
        self.assertEqual(odd.pop("severity"), "UNKNOWN")
        self.assertEqual(set(odd.values()), {"Not recorded"})
        self.assertEqual(
            data["alert_summary"], "5 (2 WARNING / 0 INFO / 1 UNKNOWN)"
        )

    def test_no_alerts_differs_from_unavailable_data(self):
        _, page = load_dashboard({"total_alerts": 0, "alerts": []})
        self.assertIn("No alerts in the latest scan.", alert_section(page))

        for analysis in ({}, {"alerts": None}, {"total_alerts": 3},
                         {"total_alerts": 3, "alerts": []}):
            with self.subTest(analysis=analysis):
                _, page = load_dashboard(analysis)
                section = alert_section(page)
                self.assertIn("Alert details are unavailable.", section)
                self.assertNotIn("No alerts in the latest scan.", section)

    def test_page_escapes_process_names(self):
        _, page = load_dashboard({
            "alerts": [{**INFO_ALERT, "process": "<img src=x onerror=alert(1)>"}]
        })
        self.assertNotIn("<img", alert_section(page))
        self.assertIn("&lt;img", alert_section(page))

    @unittest.skipUnless(shutil.which("node"), "Node.js is needed")
    def test_live_refresh_matches_the_initial_page(self):
        template = TEMPLATE.read_text(encoding="utf-8")
        start = template.index("    function escapeHTML(value) {")
        functions = template[
            start:template.index("    function updateSystemStatus(", start)
        ]
        cases = (
            {"alerts": [
                {**INFO_ALERT, "process": "<img src=x onerror='a'>"},
                WARNING_ALERT, {"type": "HIGH_CPU"},
            ]},
            {"alerts": []},
            {},
        )
        for analysis in cases:
            with self.subTest(analysis=analysis):
                data, page = load_dashboard(analysis)
                script = functions + """
const list = { scrollTop: 0, innerHTML: "" };
global.document = { getElementById: id => id === "alertList" ? list : null };
renderAlerts(""" + json.dumps(data) + """);
console.log(list.innerHTML);
"""
                result = subprocess.run(
                    [shutil.which("node"), "-e", script],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("<img", result.stdout)

                section = alert_section(page)
                initial = section[section.index(">") + 1:]
                initial = initial[:initial.rindex("</div>")]
                self.assertEqual(
                    "".join(unescape(result.stdout).split()),
                    "".join(unescape(initial).split()),
                )


if __name__ == "__main__":
    unittest.main()
