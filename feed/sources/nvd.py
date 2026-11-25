"""NVD CVE API 2.0: recent CVEs for each vendor's CPE vendor name."""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta, timezone

import httpx

from ..models import Item
from . import USER_AGENT, SourceStatus

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            data = m.get("cvssData", {})
            if "baseScore" in data:
                return float(data["baseScore"]), data.get("baseSeverity", m.get("baseSeverity", ""))
    return None, ""


def parse_nvd(data: dict, vendor: dict, min_cvss: float) -> list[Item]:
    products = [p.lower() for p in vendor.get("products") or []]
    items = []
    for wrapper in data.get("vulnerabilities", []):
        cve = wrapper.get("cve", {})
        cve_id = cve.get("id", "")
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        if products and not any(p in desc.lower() for p in products):
            continue
        score, severity = _cvss(cve.get("metrics", {}))
        if score is None or score < min_cvss:
            continue
        items.append(
            Item(
                title=f"{cve_id} ({severity.title() or 'CVSS'} {score}): {vendor['name']} — {desc[:140]}",
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                source="NVD",
                kind="cve",
                published=cve.get("published", datetime.now(timezone.utc).isoformat()),
                summary=desc[:600],
                vendors=[vendor["slug"]],
                title_vendors=[vendor["slug"]],
                cves=[cve_id],
                cvss=score,
            )
        )
    return items


def fetch_nvd(client: httpx.Client, vendors: list[dict], min_cvss: float, days: int = 7) -> tuple[list[Item], SourceStatus]:
    api_key = os.environ.get("NVD_API_KEY", "")
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    items, errors = [], []
    for i, v in enumerate(vendors):
        if i and not api_key:
            time.sleep(6.5)  # public rate limit: 5 requests / 30 s
        params = {
            "virtualMatchString": f"cpe:2.3:*:{v['cpe_vendor']}",
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
        }
        try:
            r = client.get(NVD_URL, params=params, headers=headers, timeout=40)
            r.raise_for_status()
            items.extend(parse_nvd(r.json(), v, min_cvss))
        except Exception as exc:
            errors.append(f"{v['name']}: {type(exc).__name__}")
    ok = len(errors) < len(vendors)
    return items, SourceStatus("NVD", ok, len(items), "; ".join(errors)[:200])
