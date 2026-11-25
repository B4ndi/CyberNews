"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import httpx

from ..models import Item
from . import USER_AGENT, SourceStatus

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_kev(data: dict, vendors: list[dict], lookback_days: int) -> list[Item]:
    kev_map = {name.lower(): v["slug"] for v in vendors for name in v.get("kev", [])}
    cutoff = date.today() - timedelta(days=lookback_days)
    items = []
    for v in data.get("vulnerabilities", []):
        try:
            added = date.fromisoformat(v["dateAdded"])
        except (KeyError, ValueError):
            continue
        if added < cutoff:
            continue
        cve = v.get("cveID", "")
        vendor_project = v.get("vendorProject", "")
        slug = kev_map.get(vendor_project.lower())
        ransomware = v.get("knownRansomwareCampaignUse", "").lower() == "known"
        title = f"KEV: {vendor_project} {v.get('product', '')} — {v.get('vulnerabilityName', cve)}"
        summary = (
            f"{cve} added to CISA's Known Exploited Vulnerabilities catalog on {v['dateAdded']}. "
            f"{v.get('shortDescription', '')} Required action: {v.get('requiredAction', '')} "
            f"(federal due date {v.get('dueDate', 'n/a')})."
        )
        items.append(
            Item(
                title=title,
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                source="CISA KEV",
                kind="kev",
                published=datetime(added.year, added.month, added.day, 12, tzinfo=timezone.utc).isoformat(),
                summary=summary.strip(),
                vendors=[slug] if slug else [],
                title_vendors=[slug] if slug else [],
                cves=[cve] if cve else [],
                tags=["severe"] + (["breach"] if ransomware else []),
            )
        )
    return items


def fetch_kev(client: httpx.Client, vendors: list[dict], lookback_days: int) -> tuple[list[Item], SourceStatus]:
    try:
        r = client.get(KEV_URL, headers={"User-Agent": USER_AGENT}, timeout=30)
        r.raise_for_status()
        items = parse_kev(r.json(), vendors, lookback_days)
        return items, SourceStatus("CISA KEV", True, len(items))
    except Exception as exc:
        return [], SourceStatus("CISA KEV", False, 0, f"{type(exc).__name__}: {exc}"[:200])
