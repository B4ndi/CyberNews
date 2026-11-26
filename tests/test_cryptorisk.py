from datetime import timedelta
from pathlib import Path

import pytest

from feed import cryptorisk as cr
from feed.models import Item, utcnow


@pytest.fixture(scope="module")
def clf():
    return cr.Classifier(cr.load_config())


@pytest.mark.parametrize("title,level", [
    ("Binance hacked: $400M drained from hot wallet", "critical"),
    ("Binance halts withdrawals amid liquidity concerns", "critical"),
    ("Binance suspends withdrawals temporarily after network congestion", "critical"),
    ("Tether's USDT depegs to $0.95 as redemptions surge", "critical"),
    ("Binance denies hack rumors, says funds are SAFU", "warning"),
    ("Binance freezes stolen funds from Bybit hack", "warning"),
    ("Binance faces new SEC lawsuit", "warning"),
    ("Binance hit by outage during market sell-off", "warning"),
    ("Coinbase hacked in $50M exploit", "info"),
    ("Binance lists new memecoin", None),
    ("Bitcoin price rises above $70,000", None),
    ("Hacker steals $5M from DeFi protocol", None),
])
def test_classify(clf, title, level):
    res = clf.classify(title)
    assert (res[0] if res else None) == level


def _item(title, source="CoinDesk", hours=1):
    return Item(title=title, url=f"https://x/{abs(hash((title, source)))}", source=source, kind="news",
                published=(utcnow() - timedelta(hours=hours)).isoformat())


def test_same_headline_merges_sources(clf):
    alerts = cr.alerts_from_items([_item("Binance hacked for $1B"), _item("Binance hacked for $1B", "The Block")], clf)
    assert len(alerts) == 1 and alerts[0].sources == ["CoinDesk", "The Block"]


def test_merge_only_new_and_escalations_are_fresh():
    a = cr.Alert("warning", "Binance probe", "https://x/1", "CoinDesk", utcnow().isoformat(), "r")
    kept, fresh = cr.merge({"alerts": []}, [a], 30)
    assert fresh == [a]
    state = {"alerts": [cr.asdict(x) for x in kept]}
    _, fresh = cr.merge(state, [cr.Alert("warning", "Binance probe", "https://x/1", "CoinDesk", a.published, "r")], 30)
    assert fresh == []
    _, fresh = cr.merge(state, [cr.Alert("critical", "Binance probe", "https://x/1", "CoinDesk", a.published, "r")], 30)
    assert len(fresh) == 1 and fresh[0].level == "critical"


def test_usdt_price_thresholds():
    cfg = cr.load_config()
    assert cr.price_alert(1.0002, cfg) is None
    assert cr.price_alert(0.99, cfg).level == "warning"
    assert cr.price_alert(0.97, cfg).level == "critical"


def test_critical_message_tells_what_to_do():
    a = cr.Alert("critical", "Binance hacked", "https://x", "CoinDesk", utcnow().isoformat(), "r", sources=["CoinDesk"])
    msg = cr.message(a)
    assert "/stopentry" in msg and "Binance hacked" in msg


def test_run_offline_sends_nothing_without_telegram(monkeypatch, tmp_path):
    items = [_item("Binance halts withdrawals after exploit"), _item("Old: Binance hacked", hours=48)]
    monkeypatch.setattr(cr, "fetch_feed", lambda client, f: (items, cr.SourceStatus(f["name"], True, 2)))
    monkeypatch.setattr(cr, "check_usdt", lambda client, cfg: (1.0, None, cr.SourceStatus("usdt", True, 1)))
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    sent = []
    monkeypatch.setattr(cr, "send_telegram", lambda client, text: sent.append(text) or True)
    path = tmp_path / "risk.json"
    assert cr.run(state_path=path) == 3
    state = cr.load_state(path)
    assert {a["level"] for a in state["alerts"]} == {"critical"}
    assert len(sent) == 1 and "halts withdrawals" in sent[0]  # the 48h-old story is stored but not sent
    assert cr.run(state_path=path) == 0  # nothing new on the second run


def _alert(title, hours, level="critical", incident="binance:hack"):
    pub = (utcnow() - timedelta(hours=hours)).isoformat()
    return cr.Alert(level, title, f"https://x/{abs(hash(title))}", "CoinDesk", pub, "r", incident=incident)


def test_incident_keys(clf):
    assert clf.classify("Binance hacked for $1B")[2] == "binance:hack"
    assert clf.classify("Binance halts withdrawals")[2] == "binance:withdrawals"
    assert clf.classify("USDT depegs")[2] == "tether:depeg"
    assert clf.classify("Coinbase hacked in exploit")[2] == "coinbase:hack"


def test_follow_up_coverage_of_known_incident_is_not_sent():
    cfg = cr.load_config()
    old = _alert("Binance hacked for $6B", hours=24 * 3)
    new = _alert("DOJ seeks funds from Binance hack", hours=1)
    assert cr.pick_alerts([new], [old, new], cfg) == []


def test_new_incident_sends_one_message_even_with_many_headlines():
    cfg = cr.load_config()
    fresh = [_alert(f"Binance hacked, report {i}", hours=1 + i / 10) for i in range(5)]
    assert len(cr.pick_alerts(fresh, fresh, cfg)) == 1


def test_escalation_to_other_incident_type_is_sent():
    cfg = cr.load_config()
    old = _alert("Binance hacked for $6B", hours=48)
    new = _alert("Binance halts withdrawals", hours=1, incident="binance:withdrawals")
    assert cr.pick_alerts([new], [old, new], cfg) == [new]


def test_incident_alerts_again_after_quiet_period():
    cfg = cr.load_config()
    old = _alert("Binance hacked in 2025", hours=24 * 20)
    new = _alert("Binance hacked again", hours=1)
    assert cr.pick_alerts([new], [old, new], cfg) == [new]


def test_real_first_run_would_send_one_message_per_incident():
    """data/cryptorisk.json from the first live run: ~60 headlines about one hack."""
    import json
    from pathlib import Path
    path = Path(__file__).parent.parent / "data" / "cryptorisk.json"
    if not path.exists():
        pytest.skip("no live data")
    clf = cr.Classifier(cr.load_config())
    state = json.loads(path.read_text())
    kept, _ = cr.merge(state, [], 3650, clf)
    incidents = {a.incident for a in kept}
    assert "binance:hack" in incidents
    assert len(incidents) < len(kept) / 3  # headlines collapse into a few incidents
