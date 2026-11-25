from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"


def _load(name: str) -> dict:
    with open(CONFIG_DIR / name, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@dataclass
class Config:
    vendors: list[dict]
    sources: list[dict]
    topics: dict
    watchlist: list[dict]
    settings: dict

    @classmethod
    def load(cls) -> "Config":
        topics = _load("topics.yaml")
        return cls(
            vendors=_load("vendors.yaml")["vendors"],
            sources=_load("sources.yaml")["feeds"],
            topics=topics,
            watchlist=_load("watchlist.yaml")["tickers"],
            settings=topics.get("settings", {}),
        )

    def vendor(self, slug: str) -> dict:
        return next(v for v in self.vendors if v["slug"] == slug)
