import unittest
from unittest.mock import patch

from dashboard.app import get_dashboard_data


def dashboard_data_with(inventory=None, risk=None):
    reports = {
        "software_inventory.json": inventory or {},
        "risk_report.json": risk or {},
    }

    def fake_load_json(filename, default=None):
        return reports.get(filename, {})

    with patch("dashboard.app.load_json", side_effect=fake_load_json):
        return get_dashboard_data()


class DashboardReportSchemaTests(unittest.TestCase):
    def test_software_list_is_used_when_total_packages_is_absent(self):
        data = dashboard_data_with(inventory={
            "software": [
                {"name": "package-one"},
                {"name": "package-two"},
                {"name": "package-three"},
            ]
        })

        self.assertEqual(data["software_total"], 3)

    def test_confirmed_vulnerable_true_is_counted(self):
        data = dashboard_data_with(risk={
            "assessments": [
                {"confirmed_vulnerable": True},
                {"confirmed_vulnerable": False},
            ]
        })

        self.assertEqual(data["confirmed"], 1)

    def test_confirmed_true_alone_is_not_counted(self):
        data = dashboard_data_with(risk={
            "assessments": [
                {"confirmed": True},
            ]
        })

        self.assertEqual(data["confirmed"], 0)

    def test_total_packages_takes_precedence_over_software_list_length(self):
        data = dashboard_data_with(inventory={
            "total_packages": 12,
            "software": [
                {"name": "package-one"},
                {"name": "package-two"},
            ],
        })

        self.assertEqual(data["software_total"], 12)


if __name__ == "__main__":
    unittest.main()
