"""Run the real queries on a real, empty Elasticsearch. Never point this at your own HomeSOC:

TEST_ELASTICSEARCH_URL=http://localhost:9201 python -m pytest tests/elastic
"""
import os
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk

from apps.page.store import ElasticStore
from apps.worker.main import Worker
from libs.config import Settings
from libs.elastic import ALERTS, STATUS, run_rule
from libs.rules import load_rules

URL = os.environ.get("TEST_ELASTICSEARCH_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_ELASTICSEARCH_URL is not set")

NOW = datetime(2026, 1, 2, 12, tzinfo=UTC)
RULES = {rule.id: rule for rule in load_rules()}
BAD, OTHER = "203.0.113.50", "198.51.100.9"
FIREWALL = "OPNsense.localdomain"
Log = tuple[int, str, str, str]  # seconds ago, host, program, message


@pytest.fixture
def client() -> Iterator[Elasticsearch]:
    with Elasticsearch(URL, request_timeout=30) as es:
        def clean() -> None:
            es.indices.delete(index=["proxmox-test", "suricata-test", ALERTS, STATUS], ignore_unavailable=True)
        clean()
        es.indices.create(index=ALERTS, mappings={"properties": {
            "key": {"type": "keyword"}, "severity": {"type": "keyword"}, "last_seen": {"type": "date"}}})
        yield es
        clean()


def store(es: Elasticsearch, *logs: Log, index: str = "proxmox-test") -> None:
    bulk(es, ({"_index": index, "@timestamp": (NOW - timedelta(seconds=ago)).isoformat(),
               "host_name": host, "program": program, "message": message}
              for ago, host, program, message in logs), refresh=True)


def ssh(ago: int, text: str, ip: str = BAD) -> Log:
    return ago, "pve", "sshd-session", f"{text} from {ip} port 40000 ssh2"


def packet(port: int, ip: str = BAD, flags: str = "S", source_port: int = 40123, version: int = 4) -> Log:
    middle = "4,0x0,,241,55,0,none,6,tcp,40" if version == 4 else "6,0x00,0x00000,64,tcp,6,40"
    target = "192.0.2.5" if version == 4 else "2001:db8::2"
    return 60, FIREWALL, "filterlog", (f"69,,,02f4,igc0,match,block,in,{middle},{ip},{target},"
                                       f"{source_port},{port},0,{flags},1234567,,1024,,")


def found(es: Elasticsearch, rule: str) -> list[str]:
    return sorted(RULES[rule].describe(row) for row in run_rule(es, RULES[rule], NOW))


def test_password_guessing(client: Elasticsearch) -> None:
    store(client,
          *[ssh(300 - i, f"Failed password for invalid user u{i}") for i in range(5)],
          # The attacker chose this name to blame somebody else
          ssh(200, f"Failed password for invalid user x from {OTHER} port 1 ssh2"),
          *[ssh(100, "Failed password for anna", OTHER) for _ in range(4)],
          *[ssh(700, "Failed password for anna", OTHER) for _ in range(4)])  # too long ago
    assert found(client, "HS-006") == [f"{BAD} failed 6 times on 6 accounts on pve"]


def test_login_after_failures(client: Elasticsearch) -> None:
    store(client,
          *[ssh(300 - i, "Failed password for root") for i in range(6)],
          (200, "pve", "sshd-session", f"Accepted publickey for root from {BAD} port 1 ssh2: ED25519 SHA256:x"),
          ssh(400, "Accepted password for anna", OTHER),  # signed in first, mistakes came later
          *[ssh(300 - i, "Failed password for anna", OTHER) for i in range(6)])
    assert found(client, "HS-007") == [f"{BAD} signed in as root on pve after 6 failures on 1 account"]


def test_proxmox_root_login(client: Elasticsearch) -> None:
    def line(user: str, ip: str) -> Log:
        return 60, "pve", "pvedaemon", f"authentication failure; rhost={ip} user={user} msg=Authentication failure"
    store(client, *[line("root@pam", f"::ffff:{BAD}")] * 5, line("root@pam", OTHER), line("root@pam2", OTHER))
    rows = run_rule(client, RULES["HS-002"], NOW)
    assert {(row["source_ip"], row["failures"], row["severity"]) for row in rows} == {
        (BAD, 5, "medium"), (OTHER, 1, "low")}


def test_firewall_login(client: Elasticsearch) -> None:
    store(client, (60, FIREWALL, "audit", f"/index.php: Web GUI authentication error for 'root' from {BAD}"),
          (60, FIREWALL, "audit", f"/index.php: Successful login for user 'root' from: {OTHER}"))
    assert found(client, "HS-001") == [f"{BAD} failed 1 time to sign in to {FIREWALL}, on 1 account"]


def test_port_scan(client: Elasticsearch) -> None:
    store(client,
          *[packet(port) for port in range(20, 30)],
          *[packet(port, "2001:db8::1", version=6) for port in range(20, 31)],
          *[packet(port, OTHER, "FA", 443) for port in range(40000, 40020)],  # late answers of a website
          *[packet(22, "192.0.2.77")] * 20)
    assert found(client, "HS-004") == [f"2001:db8::1 tried 11 different ports on {FIREWALL}, all blocked",
                                       f"{BAD} tried 10 different ports on {FIREWALL}, all blocked"]


def test_silent_source(client: Elasticsearch) -> None:
    store(client, *[(7300, "pve", "cron", "x")] * 100, *[(60, FIREWALL, "cron", "x")] * 100,
          *[(7300, "typo", "cron", "x")] * 5, *[(7300, "practice-server", "cron", "x")] * 100)
    store(client, *[(7300, FIREWALL, "suricata", "{}")] * 100, index="suricata-test")
    assert found(client, "HS-008") == ["No logs from pve for 2 hours"]


def test_worker_alerts_once_and_survives_a_restart(client: Elasticsearch) -> None:
    store(client, *[ssh(300 - i, "Failed password for root") for i in range(6)],
          ssh(200, "Accepted password for root"))

    def alerts() -> list[str]:
        client.indices.refresh(index=ALERTS)
        return sorted(alert.rule_id for alert in ElasticStore(client).alerts(NOW - timedelta(days=2)))

    broken = replace(RULES["HS-006"], id="HS-999", query="FROM proxmox-* | WHERE typo")
    worker = Worker(Settings(), [*RULES.values(), broken])
    worker.poll(client, NOW)
    assert alerts() == ["HS-006", "HS-007"]  # and the broken rule stopped nothing
    assert worker.health()["broken_rules"] == ["HS-999"] and not worker.health()["ok"]

    restarted = Worker(Settings())
    restarted.poll(client, NOW + timedelta(minutes=1))
    assert alerts() == ["HS-006", "HS-007"]
    assert restarted.health()["ok"] and restarted.health()["processed"] == 7

    # HomeSOC was off for two hours. The attack in that time is found afterwards.
    store(client, *[ssh(-3600 - i, "Failed password for root", OTHER) for i in range(6)])
    Worker(Settings()).poll(client, NOW + timedelta(hours=2))
    assert alerts() == ["HS-006", "HS-006", "HS-007"]
