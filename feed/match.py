"""Tag items with vendors, CVEs and topics using keyword rules."""
from __future__ import annotations

import re

from .config import Config
from .models import Item

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def _pattern(words: list[str], case_sensitive: bool | None = None) -> re.Pattern | None:
    """Whole-word alternation. All-caps words are case-sensitive unless overridden."""
    if not words:
        return None
    parts = []
    for w in sorted(set(words), key=len, reverse=True):
        esc = re.escape(w)
        cs = w.isupper() if case_sensitive is None else case_sensitive
        parts.append(esc if cs else f"(?i:{esc})")
    return re.compile(r"(?<![\w-])(?:" + "|".join(parts) + r")(?![\w-])")


class Matcher:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.vendor_res = {v["slug"]: _pattern(v["aliases"], case_sensitive=True) for v in cfg.vendors}
        self.severity_re = _pattern(cfg.topics.get("severity", []))
        self.topic_res = {k: _pattern(v) for k, v in cfg.topics.get("topics", {}).items()}

    def vendors_in(self, text: str) -> list[str]:
        return [slug for slug, rx in self.vendor_res.items() if rx and rx.search(text)]

    def tag(self, item: Item, feed: dict | None = None) -> Item:
        feed = feed or {}
        text = f"{item.title}\n{item.summary}"
        vendors = set(item.vendors) | set(self.vendors_in(text))
        title_vendors = set(item.title_vendors) | set(self.vendors_in(item.title))
        if feed.get("vendor"):
            vendors.add(feed["vendor"])
            # A vendor's advisories are about the vendor; its blog/research posts usually are not.
            if feed.get("kind") == "advisory":
                title_vendors.add(feed["vendor"])
            else:
                item.own_vendor = feed["vendor"]
        item.vendors = sorted(vendors)
        item.title_vendors = sorted(title_vendors)
        item.cves = sorted(set(item.cves) | {c.upper() for c in CVE_RE.findall(text)})

        tags = set(item.tags) if item.kind == "kev" else set()
        if self.severity_re and self.severity_re.search(text):
            tags.add("severe")
        for name, rx in self.topic_res.items():
            if rx and rx.search(text):
                tags.add(name)
        if feed.get("topic"):
            tags.add(feed["topic"])
        if feed.get("region") or item.region:
            tags.add(feed.get("region") or item.region)
        item.tags = sorted(tags)
        return item
