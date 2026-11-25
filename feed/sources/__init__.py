from dataclasses import dataclass, field


@dataclass
class SourceStatus:
    name: str
    ok: bool
    count: int = 0
    error: str = ""


@dataclass
class FetchResult:
    items: list = field(default_factory=list)
    status: list = field(default_factory=list)


USER_AGENT = "Mozilla/5.0 (compatible; blaude-feed/1.0; personal news reader)"
