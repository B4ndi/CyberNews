from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def item_id(url: str, title: str = "") -> str:
    return hashlib.sha1((url or title).strip().encode()).hexdigest()[:16]


@dataclass
class Item:
    title: str
    url: str
    source: str
    kind: str  # advisory | kev | cve | news | research | ai
    published: str  # ISO 8601 UTC
    summary: str = ""
    region: str = ""
    vendors: list[str] = field(default_factory=list)  # vendor slugs, any mention
    title_vendors: list[str] = field(default_factory=list)  # vendor slugs named in the title
    cves: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    cvss: float | None = None
    own_vendor: str = ""  # set when the item comes from a vendor's own blog/research feed
    first_seen: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = item_id(self.url, self.title)

    @property
    def published_dt(self) -> datetime:
        return parse_dt(self.published)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Item":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in known})


def parse_dt(s: str) -> datetime:
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return utcnow()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt
