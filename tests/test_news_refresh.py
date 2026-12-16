import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from intelligence import auto_update, combined_news, news_collector
from dashboard.app import get_dashboard_data


def rss_entry(url="https://example.test/story", title="Cyber alert"):
    return {"link": url, "title": title, "summary": "A <b>security</b> story", "published": "Tue, 15 Dec 2026 10:00:00 GMT"}


class NewsCollectorTests(unittest.TestCase):
    def collect_in(self, directory, responses):
        report_path = directory / "cyber_news_report.json"
        def parse(url):
            value = responses[url]
            if isinstance(value, Exception):
                raise value
            return value
        with patch.object(news_collector, "REPORT_DIR", directory), patch.object(news_collector, "OUTPUT_FILE", report_path), patch.object(news_collector, "FEEDS", [{"name": str(i), "url": str(i), "region": "GLOBAL"} for i in responses]), patch.object(news_collector.feedparser, "parse", side_effect=parse):
            report = news_collector.collect_news()
        return report_path, report

    def test_partial_feed_failure_preserves_successful_records_and_status(self):
        with tempfile.TemporaryDirectory() as temp:
            path, report = self.collect_in(Path(temp), {"1": SimpleNamespace(bozo=False, entries=[rss_entry()]), "2": OSError("offline")})
            self.assertTrue(path.exists())
            self.assertEqual(report["collection_status"], "PARTIAL")
            self.assertEqual(len(report["articles"]), 1)
            self.assertEqual(report["feed_status"][1]["status"], "FAILED")

    def test_all_feeds_failing_preserves_previous_report(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            path = directory / "cyber_news_report.json"
            original = json.dumps({
                "tool": "EagleWatch AI", "report_type": "Cyber Threat News",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "total_articles": 0, "india_related": 0, "global_articles": 0,
                "feed_status": [], "articles": [],
            }).encode()
            path.write_bytes(original)
            with self.assertRaisesRegex(RuntimeError, "All RSS feeds failed"):
                self.collect_in(directory, {"1": OSError("offline"), "2": OSError("offline")})
            self.assertEqual(path.read_bytes(), original)

    def test_empty_successful_feeds_publish_valid_empty_report(self):
        with tempfile.TemporaryDirectory() as temp:
            path, report = self.collect_in(Path(temp), {"1": SimpleNamespace(bozo=False, entries=[]), "2": SimpleNamespace(bozo=False, entries=[])})
            self.assertTrue(path.exists())
            self.assertEqual(report["total_articles"], 0)
            self.assertEqual(report["collection_status"], "SUCCESS")

    def test_malformed_and_duplicate_articles_are_skipped(self):
        with tempfile.TemporaryDirectory() as temp:
            path, report = self.collect_in(Path(temp), {"1": SimpleNamespace(bozo=False, entries=[rss_entry(), rss_entry(), {"link": "https://example.test/no-title", "title": ""}, "bad"])})
            self.assertEqual(len(report["articles"]), 1)
            self.assertEqual(json.loads(path.read_text())["total_articles"], 1)


class CombinedNewsTests(unittest.TestCase):
    def setup_reports(self, directory, rss, certin, old=None):
        rss_path, certin_path = directory / "rss.json", directory / "certin.json"
        output = directory / "combined.json"
        rss_path.write_text(json.dumps(rss), encoding="utf-8")
        certin_path.write_text(json.dumps(certin), encoding="utf-8")
        if old is not None:
            output.write_bytes(old)
        return rss_path, certin_path, output

    def test_duplicate_rss_and_certin_url_is_merged_once(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            url = "https://cert-in.org.in/advisory/CIAD-2026-1?utm_source=rss"
            rss, certin, output = self.setup_reports(directory, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 1, "articles": [{"title": "Advisory", "source": "RSS", "url": url, "published": "2026-12-15T00:00:00Z"}]}, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_advisories": 1, "advisories": [{"id": "CIAD-2026-1", "title": "Advisory", "source": "CERT-In", "url": "https://cert-in.org.in/advisory/CIAD-2026-1", "published": "December 15, 2026"}]})
            with patch.object(combined_news, "REPORT_DIR", directory), patch.object(combined_news, "RSS_FILE", rss), patch.object(combined_news, "CERTIN_FILE", certin), patch.object(combined_news, "OUTPUT_FILE", output):
                combined_news.combine_news()
            report = json.loads(output.read_text())
            self.assertEqual(len(report["articles"]), 1)

    def test_missing_invalid_input_and_invalid_records_do_not_replace_previous_report(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            old = b'{"previous":"valid"}'
            rss, certin, output = self.setup_reports(directory, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 1, "articles": "bad"}, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_advisories": 0, "advisories": []}, old)
            with patch.object(combined_news, "REPORT_DIR", directory), patch.object(combined_news, "RSS_FILE", rss), patch.object(combined_news, "CERTIN_FILE", certin), patch.object(combined_news, "OUTPUT_FILE", output):
                with self.assertRaises(ValueError):
                    combined_news.combine_news()
                certin.unlink()
                with self.assertRaises(FileNotFoundError):
                    combined_news.combine_news()
            self.assertEqual(output.read_bytes(), old)

    def test_malformed_individual_records_are_skipped(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            rss, certin, output = self.setup_reports(directory, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 2, "articles": [None, {"title": "ok", "source": "RSS", "url": "https://example.test/ok", "published": None}]}, {"collected_at": datetime.now(timezone.utc).isoformat(), "total_advisories": 1, "advisories": [None]})
            with patch.object(combined_news, "REPORT_DIR", directory), patch.object(combined_news, "RSS_FILE", rss), patch.object(combined_news, "CERTIN_FILE", certin), patch.object(combined_news, "OUTPUT_FILE", output):
                combined_news.combine_news()
            self.assertEqual(json.loads(output.read_text())["total_articles"], 1)


class NewsStatusTests(unittest.TestCase):
    @staticmethod
    def stage_report(stage, partial=False):
        module = stage["module"]
        if module == "intelligence.news_collector":
            return {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 0, "articles": [], "feed_status": [], "collection_status": "PARTIAL" if partial else "SUCCESS"}
        if module == "intelligence.certin_collector":
            return {"collected_at": datetime.now(timezone.utc).isoformat(), "total_advisories": 0, "advisories": []}
        return {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 0, "global_rss_articles": 0, "india_official_advisories": 0, "articles": []}

    def test_certin_runs_between_rss_and_merger(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            calls = []
            def fake_run(stage):
                calls.append(stage["module"])
                if stage["module"] == "intelligence.news_collector":
                    (directory / stage["report"]).write_text(json.dumps(self.stage_report(stage)))
                return {"name": stage["name"], "module": stage["module"], "status": "SUCCESS", "message": "ok"}
            with patch.object(auto_update, "REPORTS_DIR", directory), patch.object(auto_update, "run_module", side_effect=fake_run):
                results = auto_update.run_news_update()
                status = auto_update.save_status([], [], results)
            self.assertEqual(calls, ["intelligence.news_collector", "intelligence.certin_collector", "intelligence.combined_news"])
            self.assertTrue(all(item["status"] == "SUCCESS" for item in results))
            self.assertEqual(status["news"]["status"], "SUCCESS")

    def test_rss_failure_prevents_certin_and_merger(self):
        with tempfile.TemporaryDirectory() as temp:
            calls = []
            def fail_rss(stage):
                calls.append(stage["module"])
                return {"name": stage["name"], "module": stage["module"], "status": "FAILED", "message": "offline"}
            with patch.object(auto_update, "REPORTS_DIR", Path(temp)), patch.object(auto_update, "run_module", side_effect=fail_rss):
                results = auto_update.run_news_update()
            self.assertEqual(calls, ["intelligence.news_collector"])
            self.assertEqual(results[0]["status"], "FAILED")

    def test_certin_failure_prevents_merger_and_preserves_combined_report(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            combined_path = directory / "combined_cyber_news_report.json"
            original = b'{"old":"combined"}'
            combined_path.write_bytes(original)
            calls = []
            def fake_run(stage):
                calls.append(stage["module"])
                if stage["module"] == "intelligence.news_collector":
                    (directory / stage["report"]).write_text(json.dumps(self.stage_report(stage)))
                if stage["module"] == "intelligence.certin_collector":
                    return {"name": stage["name"], "module": stage["module"], "status": "FAILED", "message": "offline"}
                return {"name": stage["name"], "module": stage["module"], "status": "SUCCESS", "message": "ok"}
            with patch.object(auto_update, "REPORTS_DIR", directory), patch.object(auto_update, "run_module", side_effect=fake_run):
                results = auto_update.run_news_update()
            self.assertEqual(calls, ["intelligence.news_collector", "intelligence.certin_collector"])
            self.assertEqual(results[-1]["status"], "FAILED")
            self.assertEqual(combined_path.read_bytes(), original)

    def test_partial_rss_and_successful_certin_runs_merger_and_stays_partial(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            calls = []
            def fake_run(stage):
                calls.append(stage["module"])
                if stage["module"] == "intelligence.news_collector":
                    (directory / stage["report"]).write_text(json.dumps(self.stage_report(stage, partial=True)))
                return {"name": stage["name"], "module": stage["module"], "status": "SUCCESS", "message": "ok"}
            with patch.object(auto_update, "REPORTS_DIR", directory), patch.object(auto_update, "run_module", side_effect=fake_run):
                results = auto_update.run_news_update()
                status = auto_update.save_status([], [], results)
            self.assertEqual(calls[-1], "intelligence.combined_news")
            self.assertEqual(status["news"]["status"], "PARTIAL")

    def test_news_failure_does_not_change_legacy_overall_status_or_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(auto_update, "REPORTS_DIR", Path(temp)):
                status = auto_update.save_status([{"status": "SUCCESS"}], [{"status": "SUCCESS"}], [{"status": "FAILED", "name": "RSS"}])
            self.assertEqual(status["overall_status"], "SUCCESS")
            self.assertEqual(status["news"]["status"], "FAILED")
            self.assertIn("collectors", status)
            self.assertIn("pipeline", status)

    def test_update_all_keeps_main_success_when_optional_news_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            with (
                patch.object(auto_update, "REPORTS_DIR", Path(temp)),
                patch.object(auto_update, "run_collectors", return_value=[{"status": "SUCCESS"}] * len(auto_update.COLLECTORS)),
                patch.object(auto_update, "run_pipeline", return_value=[{"status": "SUCCESS"}] * len(auto_update.PIPELINE)),
                patch.object(auto_update, "run_news_update", return_value=[{"name": "RSS", "status": "FAILED", "message": "offline"}]),
            ):
                status = auto_update.update_all()
            self.assertEqual(status["overall_status"], "SUCCESS")
            self.assertEqual(status["news"]["status"], "FAILED")
            persisted = json.loads((Path(temp) / "intelligence_update_status.json").read_text())
            self.assertEqual(persisted["overall_status"], "SUCCESS")
            self.assertEqual(persisted["news"]["results"][0]["status"], "FAILED")

    def test_dashboard_reports_collection_time_and_three_freshness_states(self):
        now = datetime.now(timezone.utc)
        reports = {
            "cyber_news_report.json": {"collected_at": now.isoformat(), "total_articles": 0, "articles": []},
            "certin_report.json": {"collected_at": now.isoformat(), "total_advisories": 0, "advisories": []},
            "combined_cyber_news_report.json": {"collected_at": now.isoformat(), "total_articles": 0, "articles": []},
            "intelligence_update_status.json": {"news": {"status": "CURRENT"}},
        }
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            current = get_dashboard_data()
        self.assertEqual(current["news_status"], "CURRENT")
        self.assertNotEqual(current["news_collection_time"], "N/A")

        reports["certin_report.json"]["collected_at"] = "2020-01-01T00:00:00+00:00"
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            stale = get_dashboard_data()
        self.assertEqual(stale["news_status"], "STALE")

        reports["certin_report.json"]["collected_at"] = now.isoformat()
        reports["intelligence_update_status.json"]["news"]["status"] = "FAILED"
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            failed = get_dashboard_data()
        self.assertEqual(failed["news_status"], "UPDATE FAILED")

        reports["intelligence_update_status.json"]["news"]["status"] = "PARTIAL"
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            partial = get_dashboard_data()
        self.assertEqual(partial["news_status"], "PARTIAL")

    def test_legacy_status_without_news_section_uses_report_timestamp(self):
        reports = {
            "cyber_news_report.json": {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 0, "articles": []},
            "certin_report.json": {"collected_at": datetime.now(timezone.utc).isoformat(), "total_advisories": 0, "advisories": []},
            "combined_cyber_news_report.json": {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 0, "articles": []},
            "intelligence_update_status.json": {"overall_status": "SUCCESS"},
        }
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            data = get_dashboard_data()
        self.assertEqual(data["news_status"], "CURRENT")

    def test_legacy_status_without_sources_does_not_claim_current(self):
        reports = {
            "combined_cyber_news_report.json": {"collected_at": datetime.now(timezone.utc).isoformat(), "total_articles": 0, "articles": []},
            "intelligence_update_status.json": {"overall_status": "SUCCESS"},
        }
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            data = get_dashboard_data()
        self.assertEqual(data["news_status"], "STALE")

    def test_legacy_status_uses_rss_feed_status_to_show_partial(self):
        timestamp = datetime.now(timezone.utc).isoformat()
        reports = {
            "cyber_news_report.json": {"collected_at": timestamp, "total_articles": 0, "articles": [], "feed_status": [{"status": "SUCCESS"}, {"status": "FAILED"}]},
            "certin_report.json": {"collected_at": timestamp, "total_advisories": 0, "advisories": []},
            "combined_cyber_news_report.json": {"collected_at": timestamp, "total_articles": 0, "articles": []},
            "intelligence_update_status.json": {"overall_status": "SUCCESS"},
        }
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            data = get_dashboard_data()
        self.assertEqual(data["news_status"], "PARTIAL")

    def test_dashboard_does_not_mark_invalid_source_records_current(self):
        timestamp = datetime.now(timezone.utc).isoformat()
        reports = {
            "cyber_news_report.json": {"collected_at": timestamp, "total_articles": 0, "articles": []},
            "certin_report.json": {"collected_at": timestamp, "total_advisories": 1, "advisories": [None]},
            "combined_cyber_news_report.json": {"collected_at": timestamp, "total_articles": 0, "articles": []},
            "intelligence_update_status.json": {"overall_status": "SUCCESS"},
        }
        with patch("dashboard.app.load_json", side_effect=lambda filename, default=None: reports.get(filename, {})):
            data = get_dashboard_data()
        self.assertEqual(data["news_status"], "STALE")


if __name__ == "__main__":
    unittest.main()
