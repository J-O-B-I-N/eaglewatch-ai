import json
import os
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
RSS_FILE = REPORT_DIR / "cyber_news_report.json"
CERTIN_FILE = REPORT_DIR / "certin_report.json"
OUTPUT_FILE = REPORT_DIR / "combined_cyber_news_report.json"


def load_report(path):
    if not path.exists():
        raise FileNotFoundError(f"Report not found: {path}")
    with path.open(encoding="utf-8") as file:
        report = json.load(file)
    if not isinstance(report, dict):
        raise ValueError(f"Report must be a JSON object: {path}")
    return report


def canonical_url(value):
    if not isinstance(value, str):
        return None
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
        path = parts.path.rstrip("/") or "/"
        return urlunsplit((parts.scheme.lower(), host, path, query, ""))
    except ValueError:
        return None


def valid_rss_article(item):
    return (
        isinstance(item, dict)
        and isinstance(item.get("title"), str) and bool(item["title"].strip())
        and isinstance(item.get("url"), str) and canonical_url(item["url"]) is not None
        and isinstance(item.get("source"), str) and bool(item["source"].strip())
        and (item.get("published") is None or isinstance(item.get("published"), str))
    )


def valid_advisory(item):
    return (
        isinstance(item, dict)
        and isinstance(item.get("id"), str) and bool(item["id"].strip())
        and isinstance(item.get("title"), str) and bool(item["title"].strip())
        and isinstance(item.get("source"), str) and bool(item["source"].strip())
        and isinstance(item.get("url"), str) and canonical_url(item["url"]) is not None
        and isinstance(item.get("published"), str)
    )


def valid_report_metadata(report, list_field, count_field):
    timestamp = report.get("collected_at")
    if not isinstance(timestamp, str):
        return False
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return False
    records = report.get(list_field)
    return (
        parsed.tzinfo is not None
        and isinstance(records, list)
        and isinstance(report.get(count_field), int)
        and not isinstance(report.get(count_field), bool)
        and report[count_field] == len(records)
    )


def parse_sort_date(item):
    value = item.get("published")
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        try:
            return datetime.strptime(value, "%B %d, %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            return datetime.min.replace(tzinfo=timezone.utc)


def publish_report(report):
    if not isinstance(report, dict) or not isinstance(report.get("articles"), list):
        raise ValueError("Refusing to publish invalid combined report.")
    descriptor, temporary = tempfile.mkstemp(prefix=".combined_cyber_news.", suffix=".tmp", dir=REPORT_DIR)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4, ensure_ascii=False)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, OUTPUT_FILE)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def combine_news():
    rss_report = load_report(RSS_FILE)
    certin_report = load_report(CERTIN_FILE)
    rss_items = rss_report.get("articles")
    advisories = certin_report.get("advisories")
    if not valid_report_metadata(rss_report, "articles", "total_articles"):
        raise ValueError("RSS report metadata or article count is invalid.")
    if not valid_report_metadata(certin_report, "advisories", "total_advisories"):
        raise ValueError("CERT-In report metadata or advisory count is invalid.")

    # Ignore malformed individual records while retaining valid records.
    articles = [item.copy() for item in rss_items if valid_rss_article(item)]
    urls = {canonical_url(item.get("url")) for item in articles}
    advisory_ids = {item.get("advisory_id") for item in articles if item.get("advisory_id")}
    added_advisories = 0
    for advisory in advisories:
        if not valid_advisory(advisory):
            continue
        normalized_url = canonical_url(advisory["url"])
        advisory_id = advisory["id"].casefold()
        # Also catch RSS copies that identify CERT-In in the URL/title.
        rss_match = any(
            normalized_url == canonical_url(item.get("url"))
            or advisory_id in str(item.get("url", "")).casefold()
            or advisory_id in str(item.get("title", "")).casefold()
            for item in articles
        )
        if normalized_url in urls or advisory_id in {str(value).casefold() for value in advisory_ids} or rss_match:
            continue
        articles.append({
            "title": advisory["title"], "source": advisory["source"],
            "url": advisory["url"], "published": advisory["published"],
            "region": "INDIA", "category": "OFFICIAL_ADVISORY",
            "summary": advisory["title"], "verification": "OFFICIAL_SOURCE",
            "advisory_id": advisory["id"],
        })
        urls.add(normalized_url)
        advisory_ids.add(advisory["id"])
        added_advisories += 1

    articles.sort(key=parse_sort_date, reverse=True)
    report = {
        "tool": "EagleWatch AI",
        "report_type": "Combined Cyber Threat Intelligence",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_articles": len(articles),
        "global_rss_articles": len([item for item in rss_items if valid_rss_article(item)]),
        "india_official_advisories": added_advisories,
        "articles": articles,
    }
    publish_report(report)
    print("Combined threat intelligence feed created.")
    print(f"Total records: {report['total_articles']}")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    combine_news()
