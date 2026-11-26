"""Crypto exchange risk alarm: python -m feed.cryptorisk [--dry-run]

Watches crypto news for trouble at the exchange the trading bot uses (hack, halted withdrawals,
insolvency) and for the bot's stablecoin losing its peg. New critical/warning alerts go to
Telegram (TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID); all alerts are kept in data/cryptorisk.json
for the dashboard.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from pathlib import Path

import httpx
import yaml

from .config import CONFIG_DIR, ROOT
from .match import _pattern
from .models import Item, item_id, parse_dt, utcnow
from .sources import USER_AGENT, SourceStatus
from .sources.rss import fetch_feed

STATE = ROOT / "data" / "cryptorisk.json"
LEVELS = {"critical": 1, "warning": 2, "info": 3}


@dataclass
class Alert:
    level: str  # critical | warning | info
    title: str
    url: str
    source: str
    published: str
    reason: str
    id: str = ""
    first_seen: str = ""
    sent: bool = False
    sources: list[str] = field(default_factory=list)
    incident: str = ""  # e.g. "binance:hack": headlines about the same incident share this

    def __post_init__(self) -> None:
        self.id = self.id or item_id(self.url, self.title)


def load_config() -> dict:
    with open(CONFIG_DIR / "cryptorisk.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


class Classifier:
    def __init__(self, cfg: dict):
        self.ex = _pattern(cfg["exchange"]["aliases"], case_sensitive=False)
        self.stable = _pattern(cfg["stablecoin"]["aliases"])
        self.others = _pattern(cfg.get("other_exchanges", []), case_sensitive=False)
        self.crit = {k: _pattern(v) for k, v in cfg["critical"].items()}
        self.warn = {k: _pattern(v) for k, v in cfg["warning"].items()}
        self.depeg = _pattern(cfg["depeg"])
        self.soften = _pattern(cfg.get("soften", []))
        self.name = cfg["exchange"]["name"]
        self.stable_name = cfg["stablecoin"]["name"]

    @staticmethod
    def _first(groups: dict, title: str):
        for kind, rx in groups.items():
            m = rx.search(title)
            if m:
                return kind, m.group(0)
        return None

    def classify(self, title: str) -> tuple[str, str, str] | None:
        """(level, reason, incident) for a headline, or None if it isn't a risk story."""
        soft = self.soften and self.soften.search(title)
        stable_key = f"{self.stable_name.lower()}:depeg"
        if self.stable.search(title) and self.depeg.search(title):
            if soft:
                return "warning", "stablecoin peg story (softened)", stable_key
            return "critical", "stablecoin depeg", stable_key
        if self.ex.search(title):
            key = self.name.lower()
            hit = self._first(self.crit, title)
            if hit:
                if soft:
                    return "warning", f"{self.name}: '{hit[1]}' (denial/indirect)", f"{key}:{hit[0]}"
                return "critical", f"{self.name}: {hit[1]}", f"{key}:{hit[0]}"
            hit = self._first(self.warn, title)
            if hit:
                return "warning", f"{self.name}: {hit[1]}", f"{key}:{hit[0]}"
            return None
        other = self.others.search(title) if self.others else None
        if other:
            hit = self._first(self.crit, title)
            if hit and not soft:
                return "info", f"other exchange: {hit[1]}", f"{other.group(0).lower()}:{hit[0]}"
        return None


def alerts_from_items(items: list[Item], clf: Classifier) -> list[Alert]:
    out: dict[str, Alert] = {}
    for it in items:
        res = clf.classify(it.title)
        if not res:
            continue
        a = Alert(res[0], it.title, it.url, it.source, it.published, res[1], sources=[it.source], incident=res[2])
        out.setdefault(a.id, a)
    # Same headline from several outlets -> one alert listing all sources
    by_title: dict[str, Alert] = {}
    for a in out.values():
        key = " ".join(a.title.lower().split())[:90]
        if key in by_title:
            b = by_title[key]
            b.sources = sorted(set(b.sources) | set(a.sources))
        else:
            by_title[key] = a
    return list(by_title.values())


def check_usdt(client: httpx.Client, cfg: dict) -> tuple[float | None, Alert | None, SourceStatus]:
    cid = cfg["stablecoin"]["coingecko_id"]
    try:
        r = client.get("https://api.coingecko.com/api/v3/simple/price",
                       params={"ids": cid, "vs_currencies": "usd"},
                       headers={"User-Agent": USER_AGENT}, timeout=20)
        r.raise_for_status()
        px = float(r.json()[cid]["usd"])
    except Exception as exc:
        return None, None, SourceStatus("CoinGecko USDT price", False, 0, f"{type(exc).__name__}: {exc}"[:200])
    return px, price_alert(px, cfg), SourceStatus("CoinGecko USDT price", True, 1)


def price_alert(px: float, cfg: dict) -> Alert | None:
    level = ("critical" if px < cfg["usdt_critical_below"] else
             "warning" if px < cfg["usdt_warning_below"] else None)
    if not level:
        return None
    now = utcnow()
    # One alert per level per day, so a lasting depeg doesn't repeat every hour
    return Alert(level, f"USDT trading at ${px:.4f} (below ${cfg[f'usdt_{level}_below']})",
                 "https://www.coingecko.com/en/coins/tether", "CoinGecko", now.isoformat(),
                 "stablecoin price", id=f"usdt-{level}-{now:%Y%m%d}", sources=["CoinGecko"],
                 incident=f"{cfg['stablecoin']['name'].lower()}:depeg")


def load_state(path: Path = STATE) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"alerts": []}


def with_incidents(alerts: list[dict]) -> list[dict]:
    """Fill in incident keys for stored alerts (older files have none), for the dashboard."""
    clf = Classifier(load_config())
    out = []
    for a in alerts:
        res = clf.classify(a["title"]) if a.get("source") != "CoinGecko" else None
        out.append({**a, "incident": res[2] if res else (a.get("incident") or a["id"])})
    return out


def merge(state: dict, new: list[Alert], retention_days: int,
          clf: "Classifier | None" = None) -> tuple[list[Alert], list[Alert]]:
    """Returns (all alerts kept, alerts never seen before)."""
    now = utcnow()
    old = {d["id"]: Alert(**{k: v for k, v in d.items() if k in Alert.__dataclass_fields__})
           for d in state.get("alerts", [])}
    for o in old.values():  # older entries (or config changes): recompute the incident key
        res = clf.classify(o.title) if clf and o.source != "CoinGecko" else None
        if res:
            o.incident = res[2]
    fresh = []
    for a in new:
        if a.id in old:
            o = old[a.id]
            o.sources = sorted(set(o.sources) | set(a.sources))
            if LEVELS[a.level] < LEVELS[o.level]:
                o.level, o.reason, o.sent = a.level, a.reason, False  # escalated: alert again
                fresh.append(o)
        else:
            a.first_seen = now.isoformat()
            old[a.id] = a
            fresh.append(a)
    cutoff = now - timedelta(days=retention_days)
    kept = [a for a in old.values() if parse_dt(a.first_seen or a.published) >= cutoff]
    kept.sort(key=lambda a: a.published, reverse=True)
    return kept, fresh


def pick_alerts(fresh: list[Alert], kept: list[Alert], cfg: dict) -> list[Alert]:
    """At most one Telegram message per incident, and none while an incident is already ongoing:
    an incident alerts only if it had no headline of the same or higher level in the quiet period
    before this run. Follow-up coverage of a known hack therefore stays on the dashboard only."""
    now = utcnow()
    recent = now - timedelta(hours=cfg.get("alert_max_age_hours", 12))
    quiet = timedelta(days=cfg.get("quiet_days", 7))
    fresh_ids = {a.id for a in fresh}
    out = []
    for a in sorted(fresh, key=lambda a: (LEVELS[a.level], a.published)):
        if a.level not in ("critical", "warning") or a.sent or parse_dt(a.published) < recent:
            continue
        if any(o.incident == a.incident for o in out):
            continue  # one message per incident per run
        ongoing = any(
            o.incident == a.incident and o.id not in fresh_ids and LEVELS[o.level] <= LEVELS[a.level]
            and parse_dt(a.published) - parse_dt(o.published) <= quiet
            for o in kept)
        if not ongoing:
            out.append(a)
    return out


def message(a: Alert, related: int = 0) -> str:
    head = {"critical": "🚨 CRITICAL", "warning": "⚠️ Warning"}[a.level]
    lines = [f"{head}: crypto exchange risk", "", a.title, f"Sources: {', '.join(a.sources)}", a.url]
    if related:
        lines.append(f"(+{related} more headlines about this; see the dashboard)")
    lines.append("")
    if a.level == "critical":
        lines += ["Check the story first: headlines can be wrong.",
                  "If it's real: send /stopentry to the trading bot (stops new buys),",
                  "or /forceexit all to sell everything, then consider withdrawing your funds."]
    else:
        lines += ["No action needed yet. Keep an eye on it."]
    return "\n".join(lines)


def send_telegram(client: httpx.Client, text: str) -> bool:
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return False
    r = client.post(f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": chat, "text": text, "disable_web_page_preview": True}, timeout=20)
    return r.status_code == 200


def run(dry_run: bool = False, state_path: Path = STATE) -> int:
    cfg = load_config()
    clf = Classifier(cfg)
    with httpx.Client() as client:
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda f: fetch_feed(client, f), cfg["feeds"]))
        items = [i for its, _ in results for i in its]
        status = [st for _, st in results]
        px, pa, st = check_usdt(client, cfg)
        status.append(st)

        found = alerts_from_items(items, clf) + ([pa] if pa else [])
        state = load_state(state_path)
        kept, fresh = merge(state, found, cfg.get("retention_days", 30), clf)

        to_send = pick_alerts(fresh, kept, cfg)
        has_telegram = bool(os.environ.get("TELEGRAM_BOT_TOKEN") and os.environ.get("TELEGRAM_CHAT_ID"))
        for a in to_send:
            related = sum(1 for f in fresh if f.incident == a.incident and f is not a)
            if dry_run:
                print("--- would send ---\n" + message(a, related))
            elif send_telegram(client, message(a, related)):
                a.sent = True
        if to_send and not has_telegram and not dry_run:
            print("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set: alerts shown on the dashboard only", file=sys.stderr)

    new_state = {"alerts": [asdict(a) for a in kept]}
    if not dry_run:
        # Only rewrite when alerts changed, so the hourly job doesn't commit every run
        if new_state["alerts"] != state.get("alerts") or not state_path.exists():
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps(new_state, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(items)} headlines, {len(found)} risk stories, {len(fresh)} new, {len(to_send)} to alert; USDT={px}")
    for s in status:
        if not s.ok:
            print(f"  FAIL {s.name}: {s.error}", file=sys.stderr)
    # Exit code 3 tells the workflow there is something new worth rebuilding the dashboard for
    return 3 if fresh else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="feed.cryptorisk")
    ap.add_argument("--dry-run", action="store_true", help="print alerts instead of sending/saving")
    return run(ap.parse_args(argv).dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
