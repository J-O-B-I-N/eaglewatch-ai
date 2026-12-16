
import json
import os
import re
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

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
            parsed = parsedate_to_datetime(date_value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(
                timezone.utc
            ).isoformat()
        except (TypeError, ValueError, OverflowError):
            pass

    return None


def valid_article(article):
    if not isinstance(article, dict):
        return False
    published = article.get("published")
    return (
        isinstance(article.get("title"), str) and bool(article["title"].strip())
        and isinstance(article.get("source"), str) and bool(article["source"].strip())
        and isinstance(article.get("url"), str)
        and canonical_url(article["url"]) is not None
        and isinstance(article.get("summary"), str)
        and (published is None or isinstance(published, str))
    )


def canonical_url(value):
    try:
        parts = urlsplit(value.strip())
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
        host = parts.hostname.lower()
        if parts.port:
            host += f":{parts.port}"
        query = urlencode(sorted(
            (key, val) for key, val in parse_qsl(parts.query, keep_blank_values=True)
            if not key.lower().startswith("utm_") and key.lower() not in {"fbclid", "gclid"}
        ))
        return urlunsplit((parts.scheme.lower(), host, parts.path.rstrip("/") or "/", query, ""))
    except (AttributeError, ValueError):
        return None


def validate_report(report):
    return (
        isinstance(report, dict)
        and isinstance(report.get("collected_at"), str)
        and isinstance(report.get("articles"), list)
        and all(valid_article(article) for article in report["articles"])
        and report.get("total_articles") == len(report["articles"])
    )


def publish_report(report):
    if not validate_report(report):
        raise ValueError("Refusing to publish an invalid RSS report.")
    descriptor, temporary = tempfile.mkstemp(prefix=".cyber_news_report.", suffix=".tmp", dir=REPORT_DIR)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4, ensure_ascii=False)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, OUTPUT_FILE)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def collect_news():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    articles = []
    seen_urls = set()
    feed_status = []

    for feed_info in FEEDS:
        print(f"Collecting: {feed_info['name']}")

        try:
            feed = feedparser.parse(feed_info["url"])

            if feed.bozo:
                raise ValueError(str(feed.bozo_exception))

            collected = 0

            for entry in feed.entries[:30]:
                url = entry.get("link", "").strip() if isinstance(entry, dict) else ""

                normalized_url = canonical_url(url)
                if not url or normalized_url is None or normalized_url in seen_urls:
                    continue

                seen_urls.add(normalized_url)

                title = entry.get("title", "Untitled")
                title = title.strip() if isinstance(title, str) else ""
                if not title:
                    continue
                summary = re.sub(
                    r"<[^>]+>", " ", entry.get("summary", "") if isinstance(entry.get("summary", ""), str) else ""
                )
                summary = " ".join(summary.split())[:500]

                text = f"{title} {summary}".lower()

                is_india = any(
                    keyword in text for keyword in INDIA_KEYWORDS
                )

                is_security_related = any(
                    keyword in text for keyword in THREAT_KEYWORDS
                )

                article = {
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
                }
                if not valid_article(article):
                    continue
                articles.append(article)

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

    successful_feeds = sum(item["status"] == "SUCCESS" for item in feed_status)
    if successful_feeds == 0:
        raise RuntimeError("All RSS feeds failed; previous report preserved.")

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
        "collection_status": "PARTIAL" if successful_feeds < len(FEEDS) else "SUCCESS",
        "articles": articles,
    }

    publish_report(report)

    print(f"\nCollection complete: {len(articles)} articles")
    print(f"India-related: {report['india_related']}")
    print(f"Global: {report['global_articles']}")
    print(f"Report saved: {OUTPUT_FILE}")
    return report


if __name__ == "__main__":
    collect_news()
