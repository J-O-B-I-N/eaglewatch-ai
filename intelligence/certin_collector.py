import json
import re
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urljoin
from zoneinfo import ZoneInfo

import requests
from bs4 import BeautifulSoup

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
OUTPUT_FILE = REPORT_DIR / "certin_report.json"

BASE_URL = "https://www.cert-in.org.in/"
PAGE_URL = BASE_URL + "s2cMainServlet?pageid=PUBADVLIST02&year={year}"

# CERT-In publishes on Indian time, so its new year starts before UTC's.
IST = ZoneInfo("Asia/Kolkata")


def advisory_years(now=None):
    """Return the years to collect, newest first.

    January also includes the previous year, because the new list starts
    empty and December advisories are still recent.
    """
    today = (now or datetime.now(timezone.utc)).astimezone(IST)
    if today.month == 1:
        return [today.year, today.year - 1]
    return [today.year]


def fetch_advisory_pages(years):
    """Return ({year: html}, [unavailable years]); fail if none can be read.

    CERT-In answers HTTP 500 for a year that has no advisories yet, so one
    unavailable year in January must not discard the other.
    """
    pages = {}
    unavailable = []
    last_error = None

    for year in years:
        try:
            response = requests.get(
                PAGE_URL.format(year=year),
                headers={"User-Agent": "EagleWatch-AI/1.0"},
                timeout=30
            )
            response.raise_for_status()
            pages[year] = response.text
        except requests.RequestException as error:
            print(f"CERT-In advisories for {year} are unavailable: {error}")
            unavailable.append(year)
            last_error = error

    if not pages:
        raise last_error

    return pages, unavailable


def parse_advisories(html):
    """Extract advisories from one CERT-In list page."""
    soup = BeautifulSoup(html, "html.parser")
    articles = []

    for link in soup.find_all("a", href=True):
        text = link.get_text(" ", strip=True)
        match = re.search(r"CIAD-\d{4}-\d+", text)

        if not match:
            continue

        advisory_id = match.group(0)
        row = link.find_parent("tr")

        if row is None:
            continue

        date_row = row.find_next("tr")
        title_row = date_row.find_next("tr") if date_row else None

        if not date_row or not title_row:
            continue

        date_text = date_row.get_text(" ", strip=True)
        title = title_row.get_text(" ", strip=True)

        date_match = re.search(
            r"\([A-Za-z]+\s+\d{1,2},\s+\d{4}\)",
            date_text
        )

        if not date_match or not title:
            continue

        articles.append({
            "id": advisory_id,
            "title": title,
            "published": date_match.group(0).strip("()"),
            "source": "CERT-In",
            "region": "INDIA",
            "category": "OFFICIAL_ADVISORY",
            "verification": "OFFICIAL_SOURCE",
            "url": urljoin(BASE_URL, link["href"])
        })

    return articles


def collect_certin(now=None):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    pages, unavailable = fetch_advisory_pages(advisory_years(now))

    articles = []
    for html in pages.values():
        articles.extend(parse_advisories(html))

    # Remove duplicate advisory IDs
    unique = {item["id"]: item for item in articles}
    articles = list(unique.values())

    report = {
        "tool": "EagleWatch AI",
        "report_type": "CERT-In Advisories",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_advisories": len(articles),
        "source": PAGE_URL.format(year=max(pages)),
        "years_collected": list(pages),
        "years_unavailable": unavailable,
        "advisories": articles
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"Collected CERT-In advisories: {len(articles)}")
    print(f"Report saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    collect_certin()
