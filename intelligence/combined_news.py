import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

RSS_FILE = REPORT_DIR / "cyber_news_report.json"
CERTIN_FILE = REPORT_DIR / "certin_report.json"
OUTPUT_FILE = REPORT_DIR / "combined_cyber_news_report.json"


def load_report(path):
    if not path.exists():
        raise FileNotFoundError(f"Report not found: {path}")

    with path.open(encoding="utf-8") as file:
        return json.load(file)


def combine_news():
    rss_report = load_report(RSS_FILE)
    certin_report = load_report(CERTIN_FILE)

    articles = list(rss_report.get("articles", []))

    for advisory in certin_report.get("advisories", []):
        articles.append({
            "title": advisory["title"],
            "source": advisory["source"],
            "url": advisory["url"],
            "published": advisory["published"],
            "region": "INDIA",
            "category": "OFFICIAL_ADVISORY",
            "summary": advisory["title"],
            "verification": "OFFICIAL_SOURCE",
            "advisory_id": advisory["id"]
        })

    def sort_date(item):
        value = item.get("published")

        if not value:
            return datetime.min.replace(tzinfo=timezone.utc)

        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                return datetime.strptime(
                    value, "%B %d, %Y"
                ).replace(tzinfo=timezone.utc)
            except ValueError:
                return datetime.min.replace(tzinfo=timezone.utc)

    articles.sort(key=sort_date, reverse=True)

    report = {
        "tool": "EagleWatch AI",
        "report_type": "Combined Cyber Threat Intelligence",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_articles": len(articles),
        "global_rss_articles": len(rss_report.get("articles", [])),
        "india_official_advisories": len(
            certin_report.get("advisories", [])
        ),
        "articles": articles
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print("Combined threat intelligence feed created.")
    print(f"Global RSS articles: {report['global_rss_articles']}")
    print(f"India official advisories: {report['india_official_advisories']}")
    print(f"Total records: {report['total_articles']}")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    combine_news()
