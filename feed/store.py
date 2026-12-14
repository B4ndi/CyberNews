"""Persist items in data/items.json so stories keep their first-seen time and history."""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from .models import Item, parse_dt, utcnow


def load(path: Path) -> dict[str, Item]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {d["id"]: Item.from_dict(d) for d in data.get("items", [])}


def merge(existing: dict[str, Item], new: list[Item], retention_days: int) -> dict[str, Item]:
    now = utcnow()
    for it in new:
        old = existing.get(it.id)
        it.first_seen = old.first_seen if old and old.first_seen else now.isoformat()
        if not it.published:  # feed gave no date: use when we first saw it, so it doesn't look new every build
            it.published = it.first_seen
        existing[it.id] = it
    cutoff = now - timedelta(days=retention_days)
    return {k: v for k, v in existing.items() if parse_dt(v.first_seen) >= cutoff or v.published_dt >= cutoff}


def save(path: Path, items: dict[str, Item]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = sorted((i.to_dict() for i in items.values()), key=lambda d: d["published"], reverse=True)
    path.write_text(json.dumps({"items": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
