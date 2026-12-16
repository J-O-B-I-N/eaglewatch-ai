import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard.app import app, safe_http_url


URL_CASES = (
    ("valid HTTPS", "https://example.com/advisory", "https://example.com/advisory"),
    ("valid HTTP", "http://example.com/advisory", "http://example.com/advisory"),
    ("javascript URL", "javascript:alert(1)", None),
    ("data URL", "data:text/html,hello", None),
    ("empty URL", "", None),
    ("malformed URL", "https://[invalid", None),
)


def fake_load_json(filename, default=None):
    if filename == "combined_cyber_news_report.json":
        return {
            "articles": [
                {
                    "title": f"Article {index}",
                    "source": "Test source",
                    "summary": "Test summary",
                    "url": url,
                    "published": "2026-12-15T10:00:00+00:00",
                }
                for index, (_, url, _) in enumerate(URL_CASES)
            ]
        }

    return {}


class NewsUrlValidationTests(unittest.TestCase):
    def test_url_validation_cases(self):
        for label, value, expected in URL_CASES:
            with self.subTest(label=label):
                self.assertEqual(safe_http_url(value), expected)

    def test_initial_page_and_api_only_expose_safe_news_links(self):
        app.config.update(TESTING=True)

        with patch("dashboard.app.load_json", side_effect=fake_load_json):
            client = app.test_client()
            page = client.get("/")
            api = client.get("/api/dashboard")

        self.assertEqual(page.status_code, 200)
        self.assertEqual(api.status_code, 200)

        api_articles = api.get_json()["news_articles"]
        self.assertEqual(
            [article["url"] for article in api_articles],
            [expected for _, _, expected in URL_CASES],
        )

        page_html = page.get_data(as_text=True)
        self.assertIn('href="https://example.com/advisory"', page_html)
        self.assertIn('href="http://example.com/advisory"', page_html)
        self.assertNotIn('href="javascript:', page_html)
        self.assertNotIn('href="data:', page_html)
        self.assertNotIn('href="https://[invalid', page_html)

    @unittest.skipUnless(
        shutil.which("node"),
        "Node.js is needed for the refresh-render test",
    )
    def test_javascript_refresh_renderer_only_creates_safe_links(self):
        template_path = (
            Path(__file__).resolve().parents[1]
            / "dashboard"
            / "templates"
            / "index.html"
        )
        template = template_path.read_text(encoding="utf-8")

        start = template.index("    function escapeHTML(value) {")
        end = template.index("    function updateSystemStatus(", start)
        render_functions = template[start:end]

        app.config.update(TESTING=True)
        with patch("dashboard.app.load_json", side_effect=fake_load_json):
            response = app.test_client().get("/api/dashboard")

        self.assertEqual(response.status_code, 200)
        articles = response.get_json()["news_articles"]

        javascript = (
            'const assert = require("node:assert/strict");\n'
            + render_functions
            + "\n"
            + "const currentArticles = "
            + json.dumps(articles)
            + ";\n"
            + """
const area = {
    scrollTop: 0,
    innerHTML: "",
    querySelectorAll: () => []
};
const nodes = {
    newsArea: area,
    newsSearch: { value: "" },
    newsCategory: { value: "all" },
    newsFilterStatus: { textContent: "" },
    newsCount: { textContent: "" }
};

global.document = {
    getElementById: id => nodes[id] || null
};

currentNewsArticles = currentArticles;
renderNews();

const links = Array.from(
    area.innerHTML.matchAll(/href="([^"]*)"/g),
    match => match[1]
);

assert.deepEqual(links, [
    "https://example.com/advisory",
    "http://example.com/advisory"
]);
console.log("Refresh renderer created only the two safe HTTP(S) links.");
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
