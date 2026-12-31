"""Runs every rule every 30 seconds and writes an alert for each new result."""
import hashlib
import logging
import time
from datetime import UTC, datetime, timedelta
from threading import Event
from typing import Any

import httpx
from elasticsearch import BadRequestError, ConflictError, Elasticsearch, NotFoundError

from libs.config import Settings
from libs.elastic import ALERTS, STATUS, ask, connect, run_rule
from libs.rules import Row, Rule, load_rules

PAUSE = 30  # seconds between checks
STEP = timedelta(minutes=5)  # after a pause, catch up in steps that are shorter than any rule's window
CATCH_UP = timedelta(days=1)
ALL_LOGS = """FROM proxmox-*,suricata-*
| WHERE @timestamp >= ?_tstart AND @timestamp < ?_tend
| STATS logs = COUNT(*), last_seen = MAX(@timestamp)"""

logger = logging.getLogger(__name__)
logging.getLogger("elastic_transport").setLevel(logging.ERROR)


def build_alert(rule: Rule, row: Row, checked: datetime) -> dict[str, Any]:
    key = "|".join([rule.id, *(str(row[column]) for column in rule.key)])
    return {
        "@timestamp": checked.isoformat(),
        # The same finding always gets the same id, so a retry can't write it twice
        "alert_id": hashlib.sha256(f"{key}|{row['last_seen']}".encode()).hexdigest()[:20],
        "key": key,
        "rule_id": rule.id,
        "rule_name": rule.name,
        "severity": rule.severity or row["severity"],
        "attack_technique": rule.technique,
        "host_name": row["host"],
        "source_ip": row.get("source_ip"),
        "account": row.get("account"),
        "first_seen": row.get("first_seen", row["last_seen"]),
        "last_seen": row["last_seen"],
        "evidence": rule.describe(row),
    }


def is_known(client: Elasticsearch, rule: Rule, alert: dict[str, Any]) -> bool:
    """Is there already an alert about the same thing, not longer ago than the rule's quiet time?"""
    since = datetime.fromisoformat(alert["last_seen"]) - rule.quiet
    found = client.search(index=ALERTS, size=0, terminate_after=1, query={"bool": {"filter": [
        {"term": {"key": alert["key"]}}, {"range": {"last_seen": {"gte": since.isoformat()}}}]}})
    return bool(found["hits"]["total"]["value"])


class Worker:
    def __init__(self, config: Settings, rules: list[Rule] | None = None) -> None:
        self.config = config
        self.rules = rules or load_rules()
        self.last = 0.0
        self.status: dict[str, Any] = {}
        self.error = "starting"
        self.notify_error = ""

    def health(self) -> dict[str, Any]:
        running = not self.error and time.monotonic() - self.last < 180
        ok = running and not self.status.get("broken_rules")
        return dict(self.status, ok=ok, elasticsearch_connected=running, notify_error=self.notify_error,
                    worker=self.error or ("running" if running else "stale"))

    def notify(self, alert: dict[str, Any]) -> None:
        """Tell the phone about high alerts. Only the rule and the machine: the details stay at home."""
        if not self.config.ntfy_url or alert["severity"] != "high" or alert["host_name"].startswith("practice-"):
            return
        headers = {"Title": "HomeSOC", "Priority": "high"}
        if self.config.ntfy_token:
            headers["Authorization"] = f"Bearer {self.config.ntfy_token}"
        try:
            text = f"{alert['rule_name']} ({alert['host_name']})"
            httpx.post(self.config.ntfy_url, content=text, headers=headers, timeout=5).raise_for_status()
            self.notify_error = ""
        except httpx.HTTPError as error:
            self.notify_error = type(error).__name__  # shown by /health, the alert itself is stored
            logger.warning("Could not send the alert to ntfy (%s)", self.notify_error)

    def check(self, client: Elasticsearch, end: datetime) -> dict[str, Any]:
        """Run all rules for the time up to end and write the new alerts."""
        created, silent, broken = 0, [], []
        for rule in self.rules:
            try:
                rows = run_rule(client, rule, end)
                alerts = [build_alert(rule, row, end) for row in rows]
            except (BadRequestError, KeyError, TypeError, ValueError) as error:
                # A mistake in one rule file must not stop the other rules
                logger.error("Rule %s does not work: %s", rule.id, error)
                broken.append(rule.id)
                continue
            silent += [row["host"] for row in rows if "silent_minutes" in row]
            for alert in alerts:
                if is_known(client, rule, alert):
                    continue
                try:
                    client.create(index=ALERTS, id=alert["alert_id"], document=alert, refresh="wait_for")
                except ConflictError:
                    continue
                created += 1
                self.notify(alert)
        return {"alerts": created, "silent_sources": silent, "broken_rules": broken}

    def poll(self, client: Elasticsearch, now: datetime) -> None:
        if not client.indices.exists(index="proxmox-*", allow_no_indices=False):
            self.error = "waiting for the first log"
            return
        if not self.status:
            try:
                self.status = dict(client.get(index=STATUS, id="current")["_source"])
            except NotFoundError:
                pass
        saved = self.status.get("checked_until")
        done = max(datetime.fromisoformat(saved), now - CATCH_UP) if saved else now - STEP
        while done < now:
            end = min(done + STEP, now)
            result = self.check(client, end)
            logs, = ask(client, ALL_LOGS, done, end)
            self.status = {
                "@timestamp": datetime.now(UTC).isoformat(),
                "checked_until": end.isoformat(),
                "processed": self.status.get("processed", 0) + logs["logs"],
                "last_seen": logs["last_seen"] or self.status.get("last_seen"),
                **result,
                "alerts": self.status.get("alerts", 0) + result["alerts"],
            }
            client.index(index=STATUS, id="current", document=self.status)
            self.error, self.last = "", time.monotonic()
            done = end

    def run(self, stop: Event) -> None:
        delay = 2
        while not stop.is_set():
            try:
                with connect(self.config) as client:
                    while not stop.is_set():
                        self.poll(client, datetime.now(UTC))
                        delay = 2
                        stop.wait(PAUSE)
            except Exception as error:  # noqa: BLE001  whatever happens, keep watching
                self.error = type(error).__name__
                logger.warning("Trying again in %s seconds (%s: %s)", delay, self.error, error)
                stop.wait(delay)
                delay = min(delay * 2, 60)
