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
    # Dip watch
    vs_50d: float | None = None   # % above/below 50-day average
    vs_200d: float | None = None  # % above/below 200-day average
    rsi: float | None = None      # 14-day RSI (below 30 = oversold)
    off_high: float | None = None  # % below 52-week high
    dip_score: float = 0.0
    dip_reasons: list[str] = field(default_factory=list)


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
    if len(closes) >= 50:
        q.vs_50d = _pct(last, sum(closes[-50:]) / 50)
    if len(closes) >= 200:
        q.vs_200d = _pct(last, sum(closes[-200:]) / 200)
    q.rsi = rsi(closes)
    q.off_high = round((1 - last / hi) * 100, 1) if hi else None
    return q


def rsi(closes: list[float], period: int = 14) -> float | None:
    """Wilder's Relative Strength Index."""
    if len(closes) <= period:
        return None
    deltas = [closes[i] - closes[i - 1] for i in range(1, len(closes))]
    gain = sum(max(d, 0) for d in deltas[:period]) / period
    loss = sum(max(-d, 0) for d in deltas[:period]) / period
    for d in deltas[period:]:
        gain = (gain * (period - 1) + max(d, 0)) / period
        loss = (loss * (period - 1) + max(-d, 0)) / period
    if loss == 0:
        return 100.0
    return round(100 - 100 / (1 + gain / loss), 1)


def score_dip(q: Quote) -> Quote:
    """Pullback-in-an-uptrend screen. Not a prediction: it lists setups worth researching.

    Qualifies when the price is below its 50-day average, the long-term trend is intact
    (no more than 5% below the 200-day average) and it is 8-45% off its 52-week high.
    Deep falls below the 200-day average are excluded: those are downtrends, not dips.
    """
    q.dip_score, q.dip_reasons = 0.0, []
    if None in (q.vs_50d, q.vs_200d, q.rsi, q.off_high):
        return q
    if q.vs_50d >= -2 or q.vs_200d < -5 or not 8 <= q.off_high <= 45:
        return q
    score = min(-q.vs_50d, 20) * 2  # deeper below the 50-day = more stretched
    reasons = [f"{abs(q.vs_50d):.0f}% below 50-day avg", f"{q.off_high:.0f}% off 52w high"]
    if q.vs_200d >= 0:
        score += 15
        reasons.append("still above 200-day avg (uptrend)")
    else:
        reasons.append("just under 200-day avg")
    if q.rsi < 30:
        score += 25
        reasons.append(f"oversold (RSI {q.rsi:.0f})")
    elif q.rsi < 40:
        score += 10
        reasons.append(f"weak momentum (RSI {q.rsi:.0f})")
    if q.chg_1d is not None and q.chg_1d > 0:
        score += 5
        reasons.append("up today")
    q.dip_score, q.dip_reasons = round(score, 1), reasons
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
