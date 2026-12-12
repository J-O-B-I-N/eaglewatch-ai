
import json
import re
from pathlib import Path
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import feedparser


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
OUTPUT_FILE = REPORT_DIR / "cyber_news_report.json"

FEEDS = [
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "region": "GLOBAL",
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "region": "GLOBAL",
    },
    {
        "name": "Krebs on Security",
        "url": "https://krebsonsecurity.com/feed/",
        "region": "GLOBAL",
    },
    {
        "name": "CISA Advisories",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "region": "GLOBAL",
    },
]

INDIA_KEYWORDS = [
    "india", "indian", "cert-in", "certin",
    "new delhi", "mumbai", "bengaluru",
]

THREAT_KEYWORDS = [
    "ransomware", "zero-day", "zero day",
    "cyberattack", "cyber attack", "data breach",
    "actively exploited", "vulnerability",
    "malware", "phishing", "apt",
]


def parse_date(entry):
    date_value = entry.get("published") or entry.get("updated")

    if date_value:
        try:
            return parsedate_to_datetime(date_value).astimezone(
                timezone.utc
            ).isoformat()
        except (TypeError, ValueError, OverflowError):
            pass

    return None


def collect_news():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    articles = []
    seen_urls = set()
    feed_status = []

    for feed_info in FEEDS:
        print(f"Collecting: {feed_info['name']}")

        try:
            feed = feedparser.parse(feed_info["url"])

            if feed.bozo and not feed.entries:
                raise ValueError(str(feed.bozo_exception))

            collected = 0

            for entry in feed.entries[:30]:
                url = entry.get("link", "").strip()

                if not url or url in seen_urls:
                    continue

                seen_urls.add(url)

                title = entry.get("title", "Untitled").strip()
                summary = re.sub(
                    r"<[^>]+>", " ", entry.get("summary", "")
                )
                summary = " ".join(summary.split())[:500]

                text = f"{title} {summary}".lower()

                is_india = any(
                    keyword in text for keyword in INDIA_KEYWORDS
                )

                is_security_related = any(
                    keyword in text for keyword in THREAT_KEYWORDS
                )

                articles.append({
                    "title": title,
                    "source": feed_info["name"],
                    "url": url,
                    "published": parse_date(entry),
                    "region": (
                        "INDIA_RELATED" if is_india
                        else feed_info["region"]
                    ),
                    "category": (
                        "SECURITY_ALERT" if is_security_related
                        else "CYBER_NEWS"
                    ),
                    "summary": summary,
                    "verification": "SOURCE_PUBLISHED",
                })

                collected += 1

            feed_status.append({
                "source": feed_info["name"],
                "status": "SUCCESS",
                "articles": collected,
            })

        except Exception as error:
            print(f"Source failed: {feed_info['name']}: {error}")

            feed_status.append({
                "source": feed_info["name"],
                "status": "FAILED",
                "error": str(error),
            })

    articles.sort(
        key=lambda item: item["published"] or "",
        reverse=True,
    )

    report = {
        "tool": "EagleWatch AI",
        "report_type": "Cyber Threat News",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_articles": len(articles),
        "india_related": sum(
            item["region"] == "INDIA_RELATED" for item in articles
        ),
        "global_articles": sum(
            item["region"] == "GLOBAL" for item in articles
        ),
        "feed_status": feed_status,
        "articles": articles,
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\nCollection complete: {len(articles)} articles")
    print(f"India-related: {report['india_related']}")
    print(f"Global: {report['global_articles']}")
    print(f"Report saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    collect_news()
