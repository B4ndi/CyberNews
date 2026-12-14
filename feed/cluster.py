"""Merge items that describe the same story (shared CVE or similar title)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

from .models import Item

STOP = set(
    """a an the and or of to in on for with from by at as is are was were be been it its this that these those
    new how why what who after over into via amid says said report reports update updates warns warning patch
    patches fixes fixed vulnerability vulnerabilities flaw flaws attack attacks hackers security""".split()
)
WORD_RE = re.compile(r"[a-z0-9][a-z0-9\-\.]+")
KIND_PRIORITY = {"advisory": 5, "kev": 4, "cve": 3, "news": 2, "research": 1, "ai": 1}


def tokens(title: str) -> set[str]:
    return {w for w in WORD_RE.findall(title.lower()) if len(w) > 2 and w not in STOP}


@dataclass
class Cluster:
    items: list[Item]
    weights: dict[str, float] = field(default_factory=dict)  # source -> weight
    tier: int = 4
    score: float = 0.0
    sections: set[str] = field(default_factory=set)

    @property
    def primary(self) -> Item:
        return max(
            self.items,
            key=lambda i: (KIND_PRIORITY.get(i.kind, 0), self.weights.get(i.source, 1.0), len(i.summary)),
        )

    @property
    def id(self) -> str:
        return self.primary.id

    @property
    def sources(self) -> list[str]:
        return sorted({i.source for i in self.items})

    @property
    def coverage(self) -> int:
        return len(self.sources)

    @property
    def kinds(self) -> set[str]:
        return {i.kind for i in self.items}

    def _counts(self, i: Item, v: str) -> bool:
        # A vendor's own blog post about someone else's CVE doesn't make the story about that vendor.
        return v != i.own_vendor or i is self.primary or len(self.items) == 1

    @property
    def vendors(self) -> set[str]:
        return {v for i in self.items for v in i.vendors if self._counts(i, v)}

    @property
    def title_vendors(self) -> set[str]:
        return {v for i in self.items for v in i.title_vendors if self._counts(i, v)}

    @property
    def tags(self) -> set[str]:
        # The main item's tags, plus any tag that at least two items agree on.
        seen: dict[str, int] = {}
        for i in self.items:
            for t in set(i.tags):
                seen[t] = seen.get(t, 0) + 1
        return set(self.primary.tags) | {t for t, n in seen.items() if n >= 2}

    @property
    def cves(self) -> list[str]:
        return sorted({c for i in self.items for c in i.cves})

    @property
    def cvss(self) -> float | None:
        scores = [i.cvss for i in self.items if i.cvss is not None]
        return max(scores) if scores else None

    @property
    def published(self) -> datetime:
        return min(i.published_dt for i in self.items)

    @property
    def latest(self) -> datetime:
        return max(i.published_dt for i in self.items)

    @property
    def first_seen(self) -> str:
        return min((i.first_seen for i in self.items if i.first_seen), default="")


def cluster_items(items: list[Item], weights: dict[str, float], sim: float = 0.4, window_h: int = 48) -> list[Cluster]:
    n = len(items)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # Shared CVE (ignore round-ups that list many CVEs)
    by_cve: dict[str, int] = {}
    for idx, it in enumerate(items):
        if len(it.cves) > 3:
            continue
        for c in it.cves:
            if c in by_cve:
                union(by_cve[c], idx)
            else:
                by_cve[c] = idx

    # Similar titles close in time (skip structured KEV/NVD titles)
    toks = [tokens(i.title) if i.kind not in ("kev", "cve") else set() for i in items]
    times = [i.published_dt for i in items]
    order = sorted(range(n), key=lambda k: times[k])
    for a_pos, a in enumerate(order):
        if not toks[a]:
            continue
        for b in order[a_pos + 1 :]:
            if (times[b] - times[a]).total_seconds() > window_h * 3600:
                break
            if not toks[b] or items[a].source == items[b].source:
                continue
            inter = len(toks[a] & toks[b])
            if inter >= 3 and inter / len(toks[a] | toks[b]) >= sim:
                union(a, b)

    groups: dict[int, list[Item]] = {}
    for idx, it in enumerate(items):
        groups.setdefault(find(idx), []).append(it)
    return [Cluster(items=g, weights=weights) for g in groups.values()]
