"""Decide tier, score and which page sections each story belongs to."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .cluster import Cluster

HIGH_SEV_RE = re.compile(r"\b(critical|high)\b(?:[- ]severity)?", re.I)
AI_SEC_STRONG_RE = re.compile(
    r"(?i)\b(prompt injection|jailbreak\w*|model poisoning|data poisoning|exfiltrat\w+|vulnerabilit\w+|exploit\w*|malware|CVE-\d{4}-\d+|red team\w*|security)\b"
)
KIND_BASE = {"kev": 60, "advisory": 50, "cve": 35, "news": 15, "research": 5, "ai": 10}


def classify(c: Cluster, settings: dict, now: datetime | None = None) -> Cluster:
    now = now or datetime.now(timezone.utc)
    tags, kinds = c.tags, c.kinds
    tv, v = c.title_vendors, c.vendors
    severe = "severe" in tags
    text = " ".join(f"{i.title} {i.summary}" for i in c.items)
    age_h = (now - c.latest).total_seconds() / 3600
    min_cov = settings.get("min_coverage_for_industry", 3)

    # --- Tier ---
    tier = 4
    if tv:
        if "kev" in kinds:
            tier = 1
        elif "advisory" in kinds and (severe or HIGH_SEV_RE.search(text)):
            tier = 1
        elif (c.cvss or 0) >= 9.0:
            tier = 1
        elif kinds & {"news"} and (severe or tags & {"outage", "breach", "supply_chain"}):
            tier = 1
        elif kinds & {"advisory", "cve", "news"}:
            tier = 2
        else:
            tier = 3
    elif v:
        tier = 3
    c.tier = tier

    # --- Sections ---
    sections: set[str] = set()
    if v:
        sections.add("vendor")
    if tier == 1:
        sections.add("act_now")
    elif tier == 2:
        sections.add("your_vendors")

    if not tv and kinds & {"news", "advisory"}:
        nordic = bool(tags & {"nordic"})
        industry = (
            c.coverage >= min_cov
            or (severe and c.coverage >= 2)
            or (nordic and (severe or tags & {"breach", "supply_chain", "regulation"}))
            or (tags & {"regulation", "deal"} and c.coverage >= 2)
            or (severe and tags & {"supply_chain"})
        )
        if industry:
            sections.add("industry")
    if "kev" in kinds and not tv:
        sections.add("kev")

    ai_feed = "ai" in kinds
    if "ai_security" in tags and (not ai_feed or AI_SEC_STRONG_RE.search(text)):
        sections.add("ai_security")
    elif ai_feed or "ai_industry" in tags:
        sections.add("ai_industry")
    if "crypto" in tags and (severe or tags & {"breach"}):
        sections.add("crypto")
    c.sections = sections

    # --- Score (ordering within a section) ---
    score = max(KIND_BASE.get(k, 0) for k in kinds)
    score += min(c.coverage - 1, 4) * 10
    score += 20 if severe else 0
    score += 25 if tv else (5 if v else 0)
    score += 10 if tags & {"nordic"} else 0
    score += 5 if tags & {"eu"} else 0
    score += 8 if tags & {"breach", "supply_chain", "outage"} else 0
    score += (c.cvss or 0) * 2
    score += (max(c.weights.get(s, 1.0) for s in c.sources) - 1) * 50  # source weight 1.2 => +10
    score -= max(0.0, age_h - 24) * 0.5  # gentle decay after a day
    c.score = round(score, 1)
    return c


def in_window(c: Cluster, hours: float, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return c.latest >= now - timedelta(hours=hours)
