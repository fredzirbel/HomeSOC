import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import pytest
from elasticsearch import ConnectionError
from fastapi.testclient import TestClient

from apps.page.main import app, headline, kibana, lead, list_sources, warnings
from apps.page.store import Alert, DemoStore, mentions, pattern
from libs.rules import load_rules

NOW = datetime.now(UTC)
HOSTILE = "<script>alert(1)</script>"


def make(**fields: Any) -> Alert:
    doc = {"@timestamp": NOW.isoformat(), "rule_id": "HS-007", "rule_name": "Login after many wrong passwords",
           "severity": "high", "host_name": "pve", "source_ip": "203.0.113.50", "evidence": "Someone signed in"}
    return Alert.read("abc", {**doc, **fields})


class FakeStore(DemoStore):
    """Demo data, except for the one alert that a test brings along."""
    demo = False

    def __init__(self, alert: Alert) -> None:
        super().__init__()
        self.one = alert

    def alerts(self, since: datetime, severity: str = "") -> list[Alert]:
        return [self.one] if severity in ("", self.one.severity) else []

    def lines(self, alert: Alert) -> list[dict[str, Any]]:
        return [{"@timestamp": NOW.isoformat(), "host_name": "pve", "program": "sshd", "message": HOSTILE}]


class DownStore(DemoStore):
    def status(self) -> dict[str, Any]:
        raise ConnectionError("secret-host:9200 refused")


@pytest.fixture
def page() -> Iterator[TestClient]:
    before = app.state.store
    app.state.store = DemoStore()
    yield TestClient(app, base_url="http://localhost")
    app.state.store = before


def test_headline() -> None:
    assert headline(1, True) == "One alert needs you"
    assert headline(2, False) == "2 alerts need you"
    assert headline(0, True) == "Nothing needs you right now"
    assert headline(0, False) == "HomeSOC is not watching right now"


def test_lead() -> None:
    small, practice = make(severity="low"), make(host_name="practice-pve")
    assert lead([practice, small, make()]) == "Someone signed in."
    assert lead([small, practice]) == "Your practice attack was found: Someone signed in."
    assert lead([small, small, small]) == "3 smaller alerts in the last 24 hours."
    assert lead([]) == "No alerts in the last 24 hours."


def test_warnings() -> None:
    def status(minutes: int, **more: Any) -> dict[str, Any]:
        return {"checked_until": (NOW - timedelta(minutes=minutes)).isoformat(), **more}

    assert warnings(status(1, broken_rules=[]), NOW) == []
    assert "14 minutes ago" in warnings(status(14), NOW)[0]
    assert "HS-003" in warnings(status(1, broken_rules=["HS-003"]), NOW)[0]
    assert "not checked any logs" in warnings({}, NOW)[0]


def test_sources() -> None:
    def row(host: str, logs: int, hours: int) -> dict[str, Any]:
        return {"host": host, "logs": logs, "last_seen": (NOW - timedelta(hours=hours)).isoformat()}

    few, silent = row("few", 5, 0), row("pve", 500, 3)
    assert list_sources([few, silent], ["pve"], NOW) == [{"name": "pve", "age": "3 hours", "silent": True}]
    assert [source["name"] for source in list_sources([few], [], NOW)] == ["few"]


def test_practice_alerts_have_a_label_and_do_not_count(page: TestClient) -> None:
    app.state.store = FakeStore(make(host_name="practice-pve"))
    text = page.get("/").text
    assert "Nothing needs you right now" in text and '<span class="tag">Practice</span>' in text


def test_log_text_is_escaped(page: TestClient) -> None:
    app.state.store = FakeStore(make(account=HOSTILE, evidence=HOSTILE, rule_name=HOSTILE))
    for path in ("/", "/alerts/abc"):
        text = page.get(path).text
        assert HOSTILE not in text and "&lt;script&gt;alert(1)" in text


def test_old_alert_documents(page: TestClient) -> None:
    old = Alert.read("abc", {"@timestamp": NOW.isoformat(), "rule_id": "HS-900", "rule_name": "Old rule",
                             "severity": "medium", "attack_technique": "T1110"})
    assert old.techniques == ["T1110"] and old.last == NOW
    app.state.store = FakeStore(old)
    assert "Old rule" in page.get("/").text
    text = page.get("/alerts/abc").text
    assert "no longer in the rules folder" in text and "The logs behind it" not in text


def test_only_local_names_and_only_reading(page: TestClient) -> None:
    assert page.get("/", headers={"Host": "evil.example"}).status_code == 400
    assert page.get("/health", headers={"Host": "127.0.0.1:8080"}).json() == {"ok": True}
    assert page.post("/").status_code == 405


def test_security_headers_on_every_answer(page: TestClient) -> None:
    for path in ("/", "/nothing", "/static/style.css", "/health"):
        headers = page.get(path).headers
        assert "default-src 'none'" in headers["content-security-policy"]
        assert "unsafe" not in headers["content-security-policy"]
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
    assert page.get("/").headers["cache-control"] == "no-store"
    assert not re.search(r"<style|\sstyle=|<script>|\son\w+=", page.get("/").text)


def test_friendly_errors(page: TestClient) -> None:
    for path in ("/nothing", "/alerts/nothing", "/rules/HS-999"):
        answer = page.get(path)
        assert answer.status_code == 404 and "This page does not exist" in answer.text
    app.state.store = DownStore()
    answer = page.get("/")
    assert answer.status_code == 503 and "reach Elasticsearch" in answer.text
    assert "secret-host" not in answer.text


def test_whole_addresses_only() -> None:
    def found(address: str, text: str) -> bool:
        return re.fullmatch(pattern(address), text) is not None

    assert found("192.0.2.1", "from 192.0.2.1 port 22")
    assert found("192.0.2.1", "rhost=::ffff:192.0.2.1")
    assert found("192.0.2.1", "bye 192.0.2.1.")
    assert not found("192.0.2.1", "from 192.0.2.10") and not found("192.0.2.1", "from 192.0.2.1.5")
    assert not found("192.0.2.1", "from 1192.0.2.1")
    assert found("2001:db8::1", "from 2001:db8::1 port 22")
    assert not found("2001:db8::1", "from 2001:db8::1f")
    assert mentions(['1" OR true']) == "false"


def test_kibana_link() -> None:
    link = kibana("WHERE a == \"it's!\" AND b > 1", "now-10m", "now")
    assert unquote(link).endswith("query:(esql:'WHERE a == \"it!'s!!\" AND b > 1'))")
    assert not re.search(r"[ \"<>]", link)


def test_every_rule_has_a_page(page: TestClient) -> None:
    for rule in load_rules():
        assert f'href="/rules/{rule.id}"' in page.get("/rules").text
        assert page.get(f"/rules/{rule.id}").status_code == 200


def test_demo_alerts_agree_with_their_logs_and_rules(page: TestClient) -> None:
    store = DemoStore()
    rules = {rule.id: rule for rule in load_rules()}
    for alert in store.alerts(NOW - timedelta(days=7)):
        rule = rules[alert.rule_id]
        logs = [log for log in store.lines(alert) if log["host_name"] == alert.host]
        text = "\n".join(log["message"] for log in logs)
        failed = re.findall(r"(?:Failed password for (?:invalid user )?|error for ')([^ ']+)"
                            r"|(authentication failure)", text)
        row = {"source_ip": alert.address, "host": alert.host, "account": alert.account,
               "failures": len(failed), "accounts": len(set(failed)),
               "ports": len(set(re.findall(r",\d+,(\d+),0,S,", text))),
               "silent_minutes": 1440}
        assert alert.evidence == rule.describe(row)
        assert (alert.name, alert.techniques) == (rule.name, rule.technique)
        assert rule.severity in ("", alert.severity)
        if logs:
            assert datetime.fromisoformat(logs[0]["@timestamp"]) == alert.first
            assert datetime.fromisoformat(logs[-1]["@timestamp"]) == alert.last
        assert page.get(f"/alerts/{alert.id}").status_code == 200
    text = page.get("/").text
    assert "One alert needs you" in text and "Demo with made-up logs" in text
    assert "Silent for 1 day" in text and "Kibana" not in text
