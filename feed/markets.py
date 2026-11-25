"""Watchlist prices (Yahoo Finance chart API, Stooq fallback) and news-to-ticker event flags."""
from __future__ import annotations

import csv
import io
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

import httpx

from .sources import USER_AGENT, SourceStatus

YAHOO = "https://query1.finance.yahoo.com/v8/finance/chart/{symbol}"
STOOQ = "https://stooq.com/q/d/l/?s={symbol}.us&i=d"
FINNHUB_EARNINGS = "https://finnhub.io/api/v1/calendar/earnings"


@dataclass
class Quote:
    symbol: str
    name: str
    group: str
    currency: str = ""
    price: float | None = None
    chg_1d: float | None = None
    chg_1w: float | None = None
    chg_1m: float | None = None
    range_pos: float | None = None  # 0 = 52w low, 100 = 52w high
    unusual: bool = False
    earnings: str = ""
    flags: list[dict] = field(default_factory=list)
    error: str = ""


def _pct(a: float, b: float) -> float | None:
    return round((a / b - 1) * 100, 2) if b else None


def stats_from_closes(q: Quote, closes: list[float]) -> Quote:
    closes = [c for c in closes if c is not None]
    if len(closes) < 2:
        q.error = "no price data"
        return q
    last = closes[-1]
    q.price = round(last, 2)
    q.chg_1d = _pct(last, closes[-2])
    q.chg_1w = _pct(last, closes[-6]) if len(closes) > 5 else None
    q.chg_1m = _pct(last, closes[-22]) if len(closes) > 21 else None
    year = closes[-252:]
    lo, hi = min(year), max(year)
    q.range_pos = round((last - lo) / (hi - lo) * 100) if hi > lo else None
    daily = [abs(_pct(closes[i], closes[i - 1]) or 0) for i in range(max(1, len(closes) - 21), len(closes) - 1)]
    avg = sum(daily) / len(daily) if daily else 0
    q.unusual = bool(avg and q.chg_1d is not None and abs(q.chg_1d) > 2 * avg and abs(q.chg_1d) >= 2)
    return q


def _yahoo(client: httpx.Client, q: Quote) -> None:
    r = client.get(YAHOO.format(symbol=q.symbol), params={"range": "1y", "interval": "1d"},
                   headers={"User-Agent": USER_AGENT}, timeout=20)
    r.raise_for_status()
    res = r.json()["chart"]["result"][0]
    q.currency = res.get("meta", {}).get("currency", "")
    stats_from_closes(q, res["indicators"]["quote"][0]["close"])


def _stooq(client: httpx.Client, q: Quote) -> None:
    r = client.get(STOOQ.format(symbol=q.symbol.lower()), headers={"User-Agent": USER_AGENT}, timeout=20)
    r.raise_for_status()
    rows = list(csv.DictReader(io.StringIO(r.text)))
    q.currency = "USD"
    stats_from_closes(q, [float(row["Close"]) for row in rows[-260:] if row.get("Close")])


def fetch_quotes(client: httpx.Client, watchlist: list[dict]) -> tuple[list[Quote], SourceStatus]:
    quotes, failed = [], []
    for t in watchlist:
        q = Quote(t["symbol"], t["name"], t["group"])
        try:
            _yahoo(client, q)
        except Exception as exc:
            q.error = type(exc).__name__
            if re.fullmatch(r"[A-Z]{1,5}", t["symbol"]):
                try:
                    q.error = ""
                    _stooq(client, q)
                except Exception as exc2:
                    q.error = type(exc2).__name__
        if q.price is None:
            failed.append(t["symbol"])
        quotes.append(q)
    ok = len(failed) < len(watchlist)
    return quotes, SourceStatus("Market prices", ok, len(watchlist) - len(failed),
                                ("failed: " + ", ".join(failed)) if failed else "")


def fetch_earnings(client: httpx.Client, quotes: list[Quote], days: int = 21) -> SourceStatus | None:
    key = os.environ.get("FINNHUB_API_KEY")
    if not key:
        return None
    try:
        r = client.get(FINNHUB_EARNINGS, params={
            "from": date.today().isoformat(), "to": (date.today() + timedelta(days=days)).isoformat(), "token": key,
        }, timeout=20)
        r.raise_for_status()
        dates = {e["symbol"]: e["date"] for e in r.json().get("earningsCalendar", [])}
        for q in quotes:
            q.earnings = dates.get(q.symbol, "")
        return SourceStatus("Earnings calendar", True, len(dates))
    except Exception as exc:
        return SourceStatus("Earnings calendar", False, 0, type(exc).__name__)


def attach_flags(quotes: list[Quote], watchlist: list[dict], clusters, now: datetime | None = None, days: int = 3) -> None:
    """Link recent notable stories to tickers (by vendor slug or alias in the title)."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    notable = {"severe", "breach", "outage", "deal", "supply_chain", "regulation"}
    by_symbol = {t["symbol"]: t for t in watchlist}
    for q in quotes:
        t = by_symbol[q.symbol]
        alias_re = None
        if t.get("aliases"):
            alias_re = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, t["aliases"])) + r")(?![\w-])")
        for c in clusters:
            if c.latest < cutoff:
                continue
            p = c.primary
            hit = (t.get("vendor") and t["vendor"] in c.title_vendors) or (alias_re and alias_re.search(p.title))
            if not hit or not (c.tags & notable or c.tier == 1):
                continue
            label = next((lbl for tag, lbl in [("deal", "Deal"), ("outage", "Outage"), ("severe", "Exploited/critical"),
                                                ("breach", "Breach"), ("supply_chain", "Supply chain"),
                                                ("regulation", "Regulation")] if tag in c.tags), "News")
            q.flags.append({"label": label, "title": p.title, "url": p.url, "score": c.score})
        q.flags.sort(key=lambda f: f["score"], reverse=True)
        q.flags = q.flags[:3]
