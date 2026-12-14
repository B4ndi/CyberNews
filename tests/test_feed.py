from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from feed.__main__ import load_offline, main
from feed.cluster import cluster_items
from feed.config import Config
from feed.markets import Quote, rsi, score_dip, stats_from_closes
from feed.match import Matcher
from feed.models import Item
from feed.score import classify
from feed.sources.kev import parse_kev
from feed.sources.rss import parse_feed

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def cfg():
    return Config.load()


@pytest.fixture(scope="module")
def matcher(cfg):
    return Matcher(cfg)


@pytest.fixture(scope="module")
def stories(cfg, matcher):
    items, _, _ = load_offline(FIX, cfg, matcher)
    clusters = [classify(c, cfg.settings) for c in cluster_items(items, {})]
    return {c.primary.title: c for c in clusters}


def find(stories, prefix):
    return next(c for t, c in stories.items() if t.startswith(prefix))


def now_iso(hours_ago=0):
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()


def test_vendor_matching_is_case_sensitive_whole_word(matcher):
    assert matcher.vendors_in("F5 patches BIG-IP") == ["f5"]
    assert matcher.vendors_in("press f5 to refresh") == []
    assert matcher.vendors_in("We went to a check point") == []
    assert matcher.vendors_in("Trend Micro and Splunk") == ["trendai", "splunk"]


def test_kev_for_vendor_is_act_now_and_merges_news(stories):
    c = find(stories, "KEV: F5")
    assert c.tier == 1 and "act_now" in c.sections
    assert c.coverage == 3  # KEV + 2 outlets merged via the CVE


def test_vendor_news_with_critical_flaws_is_tier1(stories):
    assert find(stories, "Trend Micro Apex One").tier == 1


def test_medium_vendor_advisory_is_tier2(stories):
    c = find(stories, "Tenable Nessus")
    assert c.tier == 2 and "your_vendors" in c.sections


def test_industry_needs_coverage_or_nordic(stories):
    assert "industry" in find(stories, "Microsoft").sections
    assert "industry" in find(stories, "Major Norwegian").sections
    assert "industry" in find(stories, "EU").sections  # regulation, 2 sources
    assert not find(stories, "Some minor blog").sections


def test_ai_split(stories):
    assert "ai_security" in find(stories, "Prompt injection").sections
    assert "ai_industry" in find(stories, "Anthropic releases").sections


def test_crypto_breach_goes_to_signals(stories):
    assert "crypto" in find(stories, "Crypto exchange").sections


def test_parse_rss(matcher):
    rss = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
    <item><title>CrowdStrike &amp; F5 news</title><link>https://x/1</link><description>&lt;p&gt;CVE-2026-1234 critical&lt;/p&gt;</description>
    <pubDate>{datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate></item>
    <item><title>Old</title><link>https://x/2</link><pubDate>Mon, 01 Jan 2024 00:00:00 +0000</pubDate></item>
    </channel></rss>"""
    items = parse_feed(rss, {"name": "T", "kind": "news"})
    assert len(items) == 1 and items[0].summary == "CVE-2026-1234 critical"
    tagged = matcher.tag(items[0])
    assert tagged.title_vendors == ["crowdstrike", "f5"] and tagged.cves == ["CVE-2026-1234"]


def test_parse_kev(cfg):
    today = datetime.now(timezone.utc).date().isoformat()
    data = {"vulnerabilities": [
        {"cveID": "CVE-2026-1", "vendorProject": "Check Point", "product": "Quantum", "vulnerabilityName": "x", "dateAdded": today},
        {"cveID": "CVE-2026-2", "vendorProject": "Ivanti", "product": "EPMM", "vulnerabilityName": "y", "dateAdded": today},
        {"cveID": "CVE-2010-3", "vendorProject": "F5", "product": "old", "vulnerabilityName": "z", "dateAdded": "2010-01-01"},
    ]}
    items = parse_kev(data, cfg.vendors, 30)
    assert [i.vendors for i in items] == [["checkpoint"], []]


def test_quote_stats():
    q = stats_from_closes(Quote("X", "X", "G"), [100.0] * 30 + [101.0, 110.0])
    assert q.chg_1d == pytest.approx(8.91, 0.01) and q.unusual and q.range_pos == 100


def test_offline_build_renders(tmp_path):
    assert main(["--offline", str(FIX), "--out", str(tmp_path), "--data", str(tmp_path / "d.json")]) == 0
    html = (tmp_path / "index.html").read_text()
    for s in ("Act now", "Industry", "AI security", "Signals", "Darktrace", "CRWD"):
        assert s in html


def test_rsi_extremes():
    assert rsi([float(i) for i in range(1, 30)]) == 100.0
    assert rsi([float(i) for i in range(30, 1, -1)]) == 0.0


def _q(**kw):
    q = Quote("X", "X", "G", chg_1d=0.5)
    for k, v in kw.items():
        setattr(q, k, v)
    return q


def test_dip_watch_picks_pullback_in_uptrend():
    q = score_dip(_q(vs_50d=-10, vs_200d=2, rsi=27, off_high=20))
    assert q.dip_score > 60 and any("oversold" in r for r in q.dip_reasons)


@pytest.mark.parametrize("kw", [
    dict(vs_50d=3, vs_200d=10, rsi=60, off_high=3),     # not a dip
    dict(vs_50d=-15, vs_200d=-20, rsi=25, off_high=50),  # downtrend / falling knife
    dict(vs_50d=-5, vs_200d=4, rsi=45, off_high=4),      # barely off the high
])
def test_dip_watch_excludes(kw):
    assert score_dip(_q(**kw)).dip_score == 0


def test_dip_section_renders(tmp_path):
    main(["--offline", str(FIX), "--out", str(tmp_path), "--data", str(tmp_path / "d.json")])
    html = (tmp_path / "index.html").read_text()
    assert "Dip watch" in html and "oversold (RSI 28)" in html


def test_vendor_blog_posts_are_not_about_the_vendor(matcher):
    post = Item(title="Patch Tuesday: one zero-day", url="https://x/pt", source="CrowdStrike Blog",
                kind="research", published=now_iso())
    matcher.tag(post, {"name": "CrowdStrike Blog", "kind": "research", "vendor": "crowdstrike"})
    assert post.vendors == ["crowdstrike"] and post.title_vendors == []
    adv = Item(title="SVD-2026-1", url="https://x/svd", source="Splunk Advisories", kind="advisory", published=now_iso())
    matcher.tag(adv, {"name": "Splunk Advisories", "kind": "advisory", "vendor": "splunk"})
    assert adv.title_vendors == ["splunk"]


def test_nvd_falls_back_when_key_is_rejected(monkeypatch, cfg):
    import httpx
    from feed.sources import nvd

    calls = []

    def handler(request):
        calls.append(request.headers.get("apiKey"))
        if request.headers.get("apiKey"):
            return httpx.Response(404)
        return httpx.Response(200, json={"vulnerabilities": []})

    monkeypatch.setenv("NVD_API_KEY", "not-activated")
    monkeypatch.setattr(nvd.time, "sleep", lambda s: None)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        items, status = nvd.fetch_nvd(client, cfg.vendors[:2], 7.0)
    assert status.ok and "API key rejected (HTTP 404)" in status.error
    assert calls == ["not-activated", None, None]


def test_google_news_titles_drop_publisher():
    rss = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
    <item><title>Trend Micro patches Apex One - SecurityWeek</title><link>https://n/1</link>
    <pubDate>{datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate></item></channel></rss>"""
    assert parse_feed(rss, {"name": "Google News: TrendAI"})[0].title == "Trend Micro patches Apex One"


def test_build_json_written_for_refresh_button(tmp_path):
    import json
    main(["--offline", str(FIX), "--out", str(tmp_path), "--data", str(tmp_path / "d.json")])
    built = json.loads((tmp_path / "build.json").read_text())["generated"]
    assert built in (tmp_path / "index.html").read_text()
    assert 'id="refreshbtn"' in (tmp_path / "index.html").read_text()


def test_all_tab_lists_every_story_newest_first(tmp_path):
    import re
    main(["--offline", str(FIX), "--out", str(tmp_path), "--data", str(tmp_path / "d.json")])
    html = (tmp_path / "index.html").read_text()
    all_list = html.split('id="all-list"', 1)[1].split("<!-- VENDORS -->", 1)[0]
    dates = re.findall(r'data-published="([^"]+)"', all_list)
    assert len(dates) > 10 and dates == sorted(dates, reverse=True)


def test_undated_entry_keeps_first_seen_time():
    from feed import store
    old = Item(title="Kryssord", url="https://x/k", source="S", kind="news", published="2026-11-25T08:00:00+00:00",
               first_seen="2026-11-25T08:00:00+00:00")
    again = Item(title="Kryssord", url="https://x/k", source="S", kind="news", published="")
    merged = store.merge({old.id: old}, [again], 30)
    assert merged[old.id].published == "2026-11-25T08:00:00+00:00"


def test_vendor_blog_on_someone_elses_cve_does_not_tag_the_story(matcher):
    now = datetime.now(timezone.utc).isoformat()
    adv = Item(title="Critical flaw in Microsoft IIS", url="https://cisa/1", source="CISA Advisories", kind="advisory",
               published=now, summary="CVE-2026-1111 is exploited.")
    blog = Item(title="CrowdStrike responds to CVE-2026-1111 exploitation", url="https://cs/1", source="CrowdStrike Blog",
                kind="research", published=now)
    matcher.tag(adv, {"kind": "advisory"})
    matcher.tag(blog, {"kind": "research", "vendor": "crowdstrike"})
    (c,) = cluster_items([adv, blog], {"CISA Advisories": 1.3})
    assert c.primary is adv
    assert not c.vendors and not c.title_vendors
