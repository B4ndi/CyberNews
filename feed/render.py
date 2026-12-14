from __future__ import annotations

import json

from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .cluster import Cluster
from .config import Config
from .models import parse_dt
from .score import in_window

TZ = ZoneInfo("Europe/Oslo")
TAG_LABELS = {
    "breach": "Breach/ransomware", "supply_chain": "Supply chain", "outage": "Outage", "regulation": "Regulation",
    "deal": "Deal", "nordic": "Nordic", "eu": "EU", "crypto": "Crypto", "severe": "Exploited/critical",
}
KIND_LABELS = {"advisory": "Advisory", "kev": "KEV", "cve": "CVE", "news": "News", "research": "Research", "ai": "AI"}


def when(dt: datetime, now: datetime) -> str:
    local, today = dt.astimezone(TZ), now.astimezone(TZ).date()
    if local.date() == today:
        return f"Today {local:%H:%M}"
    if local.date() == today - timedelta(days=1):
        return f"Yesterday {local:%H:%M}"
    return f"{local:%a %d %b}"


def chips(c: Cluster, vendor_names: list[str]) -> list[dict]:
    """At most two labels on the collapsed row: how serious, and whose product."""
    out = []
    if "kev" in c.kinds:
        out.append({"text": "Exploited", "cls": "crit"})
    elif (c.cvss or 0) >= 9:
        out.append({"text": f"CVSS {c.cvss}", "cls": "crit"})
    elif "severe" in c.tags:
        out.append({"text": "Critical", "cls": "warn"})
    if vendor_names:
        out.append({"text": vendor_names[0], "cls": "vendor"})
    return out


def card(c: Cluster, cfg: Config, now: datetime) -> dict:
    p = c.primary
    names = {v["slug"]: v["name"] for v in cfg.vendors}
    others = [i for i in c.items if i is not p]
    return {
        "id": c.id,
        "title": p.title,
        "url": p.url,
        "source": p.source,
        "also": list({i.source: {"source": i.source, "url": i.url}
                      for i in sorted(others, key=lambda i: i.source) if i.source != p.source}.values())[:6],
        "coverage": c.coverage,
        "summary": p.summary,
        "kind": p.kind,
        "kinds": sorted(c.kinds),
        "kind_label": KIND_LABELS.get(p.kind, p.kind),
        "tier": c.tier,
        "score": c.score,
        "vendors": [names[v] for v in sorted(c.title_vendors or c.vendors) if v in names],
        "vendor_slugs": sorted(c.vendors),
        "cves": c.cves[:3],
        "more_cves": max(0, len(c.cves) - 3),
        "cvss": c.cvss,
        "kev": "kev" in c.kinds,
        "tags": [TAG_LABELS[t] for t in sorted(c.tags) if t in TAG_LABELS],
        "when": when(c.latest, now),
        "published": c.latest.isoformat(),
        "first_seen": c.first_seen,
        "chips": chips(c, [names[v] for v in sorted(c.title_vendors or c.vendors) if v in names]),
        "has_detail": bool(p.summary or others or c.tags or c.cves),
    }


def risk_rows(alerts: list[dict], now: datetime, days: int = 7) -> list[dict]:
    """Crypto exchange risk alerts (from data/cryptorisk.json), one row per incident
    (e.g. all headlines about one Binance hack), most severe first."""
    order = {"critical": 0, "warning": 1, "info": 2}
    groups: dict[str, list[dict]] = {}
    for a in alerts:
        if now - parse_dt(a["published"]) <= timedelta(days=days):
            groups.setdefault(a.get("incident") or a["id"], []).append(a)
    rows = []
    for g in groups.values():
        g.sort(key=lambda a: a["published"], reverse=True)
        top = min(g, key=lambda a: order.get(a["level"], 9))  # most severe, newest among equals
        latest = parse_dt(g[0]["published"])
        first = parse_dt(g[-1]["published"])
        rows.append({
            **top,
            "published": g[0]["published"],
            "when": when(latest, now),
            "since": when(first, now) if len(g) > 1 else "",
            "count": len(g),
            "sources": sorted({src for a in g for src in a.get("sources") or [a["source"]]}),
            "sent": any(a.get("sent") for a in g),
            "more": [{"title": a["title"], "url": a["url"]} for a in g if a is not top][:3],
            "recent": now - latest <= timedelta(hours=72),
        })
    rows.sort(key=lambda r: r["published"], reverse=True)
    rows.sort(key=lambda r: order.get(r["level"], 9))
    return rows


def build_context(clusters: list[Cluster], quotes, status, cfg: Config, now: datetime | None = None,
                  crypto_risk: list[dict] | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    risk = risk_rows(crypto_risk or [], now)
    s = cfg.settings
    today_h = s.get("today_window_hours", 36)
    by_score = sorted(clusters, key=lambda c: c.score, reverse=True)

    def pick(section: str, hours: float, limit: int | None = None) -> list[dict]:
        rows = [card(c, cfg, now) for c in by_score if section in c.sections and in_window(c, hours, now)]
        return rows[:limit] if limit else rows

    vendors = []
    for v in cfg.vendors:
        rows = [c for c in clusters if v["slug"] in c.vendors]
        rows.sort(key=lambda c: c.latest, reverse=True)
        cards = [card(c, cfg, now) for c in rows]
        vendors.append({
            "slug": v["slug"], "name": v["name"], "items": cards,
            "alerts": sum(1 for c in rows if c.tier == 1 and in_window(c, 72, now)),
            "kinds": sorted({k for c in cards for k in c["kinds"]}, key=list(KIND_LABELS).index),
        })

    groups: dict[str, list] = {}
    for q in quotes:
        groups.setdefault(q.group, []).append(q)

    act_now = pick("act_now", 72)
    your_vendors = pick("your_vendors", today_h, s.get("max_tier2", 10))
    industry = pick("industry", today_h, s.get("max_industry", 5))
    shown = {r["id"] for r in act_now + your_vendors + industry}
    return {
        "generated": now.astimezone(TZ).strftime("%A %d %B %Y, %H:%M"),
        "generated_iso": now.isoformat(),
        "act_now": act_now,
        "your_vendors": your_vendors,
        "industry": industry,
        # KEV entries not already shown higher up on Today
        "kev": [r for r in pick("kev", 72) if r["id"] not in shown][:8],
        "ai_security": pick("ai_security", 24 * 7, 25),
        "ai_industry": pick("ai_industry", 24 * 7, 25),
        "crypto": pick("crypto", 24 * 3, 6),
        "crypto_risk": risk,
        "crypto_risk_now": [r for r in risk if r["recent"] and r["level"] in ("critical", "warning")],
        "vendors": vendors,
        "all_items": [card(c, cfg, now) for c in sorted(clusters, key=lambda c: c.latest, reverse=True)],
        "all_kinds": [k for k in KIND_LABELS if any(k in c.kinds for c in clusters)],
        "kind_labels": KIND_LABELS,
        "quote_groups": groups,
        "strip": [q for q in quotes if q.group in ("Vendors", "Crypto") and q.price is not None],
        "flagged": [q for q in quotes if q.flags or q.unusual],
        "dips": sorted((q for q in quotes if q.dip_score > 0), key=lambda q: q.dip_score, reverse=True)[:8],
        "status": sorted(status, key=lambda st: (st.ok, st.name)),
        "status_failed": sum(1 for st in status if not st.ok),
    }


def render(ctx: dict, out_dir: Path) -> Path:
    env = Environment(
        loader=FileSystemLoader(Path(__file__).parent / "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True, lstrip_blocks=True,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "index.html"
    out.write_text(env.get_template("index.html.j2").render(**ctx), encoding="utf-8")
    # Polled by the Refresh button to detect when a new build is live.
    (out_dir / "build.json").write_text(json.dumps({"generated": ctx["generated_iso"]}), encoding="utf-8")
    return out
