from __future__ import annotations

import calendar
import html
import re
from datetime import datetime, timedelta, timezone

import feedparser
import httpx

from ..models import Item
from . import USER_AGENT, SourceStatus

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def clean(text: str, limit: int = 600) -> str:
    text = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", text or ""))).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def _entry_time(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        t = entry.get(key)
        if t:
            return datetime.fromtimestamp(calendar.timegm(t), tz=timezone.utc)
    return None


def parse_feed(content: bytes | str, feed: dict, max_age_days: int = 7) -> list[Item]:
    parsed = feedparser.parse(content)
    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    items = []
    for e in parsed.entries:
        title = clean(e.get("title", ""), 300)
        if feed["name"].startswith("Google News") and " - " in title:
            title = title.rsplit(" - ", 1)[0]  # drop the " - Publisher" suffix
        link = e.get("link", "")
        if not title or not link:
            continue
        when = _entry_time(e)
        if when and when < cutoff:
            continue
        summary = e.get("summary") or ""
        if not summary and e.get("content"):
            summary = e["content"][0].get("value", "")
        items.append(
            Item(
                title=title,
                url=link,
                source=feed["name"],
                kind=feed.get("kind", "news"),
                published=when.isoformat() if when else "",  # store.merge dates undated entries
                summary=clean(summary),
                region=feed.get("region", ""),
            )
        )
    return items


def fetch_feed(client: httpx.Client, feed: dict) -> tuple[list[Item], SourceStatus]:
    try:
        r = client.get(feed["url"], headers={"User-Agent": USER_AGENT}, follow_redirects=True, timeout=20)
        r.raise_for_status()
        items = parse_feed(r.content, feed)
        if not items and not feedparser.parse(r.content).entries:
            return [], SourceStatus(feed["name"], False, 0, "no entries (not a feed?)")
        return items, SourceStatus(feed["name"], True, len(items))
    except Exception as exc:  # one bad feed must never break the run
        return [], SourceStatus(feed["name"], False, 0, f"{type(exc).__name__}: {exc}"[:200])
