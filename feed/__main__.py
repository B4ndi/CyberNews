"""Build the feed: python -m feed [--offline FIXTURE_DIR] [--out site]"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from . import cryptorisk, store
from .cluster import cluster_items
from .config import ROOT, Config
from .markets import Quote, attach_flags, score_dip, fetch_earnings, fetch_quotes
from .match import Matcher
from .models import Item
from .render import build_context, render
from .score import classify
from .sources import SourceStatus
from .sources.kev import fetch_kev
from .sources.nvd import fetch_nvd
from .sources.rss import fetch_feed


def fetch_all(cfg: Config, matcher: Matcher) -> tuple[list[Item], list[SourceStatus], list[Quote]]:
    items: list[Item] = []
    status: list[SourceStatus] = []
    with httpx.Client(http2=False) as client:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda f: (f, *fetch_feed(client, f)), cfg.sources))
        for feed, its, st in results:
            items.extend(matcher.tag(i, feed) for i in its)
            status.append(st)

        kev_items, st = fetch_kev(client, cfg.vendors, cfg.settings.get("kev_lookback_days", 30))
        items.extend(matcher.tag(i) for i in kev_items)
        status.append(st)

        nvd_items, st = fetch_nvd(client, cfg.vendors, cfg.settings.get("nvd_min_cvss", 7.0))
        items.extend(matcher.tag(i) for i in nvd_items)
        status.append(st)

        quotes, st = fetch_quotes(client, cfg.watchlist)
        status.append(st)
        est = fetch_earnings(client, quotes)
        if est:
            status.append(est)
    return items, status, quotes


def load_offline(fixture_dir: Path, cfg: Config, matcher: Matcher):
    data = json.loads((fixture_dir / "items.json").read_text())
    now = datetime.now(timezone.utc)
    for d in data["items"]:
        if "ago_h" in d:  # fixtures use relative times so windows stay valid
            d["published"] = (now - timedelta(hours=d.pop("ago_h"))).isoformat()
    items = [matcher.tag(Item.from_dict(d), next((f for f in cfg.sources if f["name"] == d["source"]), None))
             for d in data["items"]]
    quotes = [Quote(**q) for q in data.get("quotes", [])]
    status = [SourceStatus(**s) for s in data.get("status", [])]
    return items, status, quotes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="feed")
    ap.add_argument("--offline", type=Path, help="build from a fixture dir instead of the network")
    ap.add_argument("--out", type=Path, default=ROOT / "site")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "items.json")
    ap.add_argument("--no-save", action="store_true", help="don't update the data file")
    args = ap.parse_args(argv)

    cfg = Config.load()
    matcher = Matcher(cfg)
    if args.offline:
        new, status, quotes = load_offline(args.offline, cfg, matcher)
    else:
        new, status, quotes = fetch_all(cfg, matcher)

    stored = store.load(args.data)
    if not args.offline:  # forget items from sources that were removed from config
        known = {f["name"] for f in cfg.sources} | {"CISA KEV", "NVD"}
        stored = {k: v for k, v in stored.items() if v.source in known}
    all_items = store.merge(stored, new, cfg.settings.get("retention_days", 30))
    # Re-tag stored items so config changes apply to history too
    feeds = {f["name"]: f for f in cfg.sources}
    items = [matcher.tag(i, feeds.get(i.source)) for i in all_items.values()]
    if not args.no_save and not args.offline:
        store.save(args.data, all_items)

    weights = {f["name"]: f.get("weight", 1.0) for f in cfg.sources} | {"CISA KEV": 1.3, "NVD": 1.0}
    clusters = [classify(c, cfg.settings) for c in cluster_items(items, weights)]
    attach_flags(quotes, cfg.watchlist, clusters)
    for q in quotes:
        score_dip(q)

    risk_path = args.offline / "cryptorisk.json" if args.offline else cryptorisk.STATE
    risk = cryptorisk.with_incidents(cryptorisk.load_state(risk_path)["alerts"])
    out = render(build_context(clusters, quotes, status, cfg, crypto_risk=risk), args.out)
    print(f"{len(new)} fetched, {len(items)} stored, {len(clusters)} stories -> {out}")
    for s in sorted(status, key=lambda s: (s.ok, s.name)):
        mark = "OK  " if s.ok else "FAIL"
        print(f"  {mark} {s.name}: {s.count}{' - ' + s.error if s.error else ''}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
