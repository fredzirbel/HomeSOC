"""Where the page gets its data: from Elasticsearch, or from demo.json in demo mode."""
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from elasticsearch import BadRequestError, Elasticsearch, NotFoundError

from libs.elastic import ALERTS, STATUS, ask
from libs.rules import Row

MINUTE = timedelta(minutes=1)
LINES = 50
PRACTICE = "practice-"

# The same idea as rule HS-008, but it also returns sources that still send
SOURCES = """FROM proxmox-*,suricata-* METADATA _index
| WHERE @timestamp >= ?_tstart AND @timestamp < ?_tend
| WHERE NOT STARTS_WITH(COALESCE(host_name, ""), "practice-")
| EVAL host = CASE(STARTS_WITH(_index, "suricata-"), "Suricata", host_name)
| STATS logs = COUNT(*), last_seen = MAX(@timestamp) BY host
| WHERE host IS NOT NULL
| SORT logs DESC
| LIMIT 12"""
MINUTES = """FROM proxmox-*,suricata-*
| WHERE @timestamp >= ?_tstart AND @timestamp < ?_tend
| STATS logs = COUNT(*), hits = COUNT(*) WHERE {condition}
    BY minute = DATE_TRUNC(1 minute, @timestamp)"""
# Kibana gets this query too, so the address is part of the text and not a parameter
BEHIND = """FROM proxmox-*
| WHERE @timestamp >= ?_tstart AND @timestamp <= ?_tend
| WHERE {condition}
| KEEP @timestamp, host_name, program, message
| SORT @timestamp"""


def is_address(text: str) -> bool:
    """Only these characters may become part of a query."""
    return re.fullmatch(r"[0-9a-fA-F:.]+", text) is not None


def pattern(address: str) -> str:
    """Match a log with this whole address, so 192.0.2.1 does not find 192.0.2.10.

    Works in ES|QL (RLIKE) and in Python (re.fullmatch).
    """
    own = "0-9a-fA-F:" if ":" in address else "0-9"
    whole = address.replace(".", "[.]")
    return f"(.*[^{own}.])?{whole}([^{own}.].*|[.]([^{own}].*)?)?"


def mentions(addresses: list[str]) -> str:
    return " OR ".join(f'message RLIKE "{pattern(a)}"' for a in addresses if is_address(a)) or "false"


def parse_time(value: Any) -> datetime | None:
    try:
        time = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return time if time.tzinfo else time.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Alert:
    """An alert document. Older ones lack some of the fields."""
    id: str
    rule_id: str
    name: str
    severity: str
    techniques: list[str]
    host: str
    address: str
    account: str
    first: datetime | None
    last: datetime
    checked: datetime
    evidence: str

    @classmethod
    def read(cls, id: str, doc: Row) -> "Alert":
        checked = parse_time(doc.get("@timestamp")) or datetime.fromtimestamp(0, UTC)
        name = doc.get("rule_name") or "Alert"
        technique = doc.get("attack_technique") or []
        return cls(
            id=id,
            rule_id=doc.get("rule_id") or "",
            name=name,
            severity=str(doc.get("severity") or "low").lower(),
            techniques=[technique] if isinstance(technique, str) else technique,
            host=doc.get("host_name") or "",
            address=doc.get("source_ip") or "",
            account=doc.get("account") or "",
            first=parse_time(doc.get("first_seen")),
            last=parse_time(doc.get("last_seen")) or checked,
            checked=checked,
            evidence=doc.get("evidence") or name,
        )

    @property
    def practice(self) -> bool:
        return self.host.startswith(PRACTICE)

    @property
    def start(self) -> datetime:
        """From when on to look for its logs. An old alert only says when it was written."""
        return self.first or self.last - 10 * MINUTE


class Store(Protocol):
    demo: bool

    def status(self) -> Row: ...
    def alerts(self, since: datetime, severity: str = "") -> list[Alert]: ...
    def alert(self, id: str) -> Alert | None: ...
    def sources(self, now: datetime) -> list[Row]: ...
    def minutes(self, addresses: list[str], start: datetime, end: datetime) -> list[Row]: ...
    def lines(self, alert: Alert) -> list[Row]: ...


class ElasticStore:
    demo = False

    def __init__(self, client: Elasticsearch) -> None:
        self.client = client

    def _get(self, index: str, id: str) -> Row | None:
        try:
            return dict(self.client.get(index=index, id=id)["_source"])
        except NotFoundError:
            return None

    def _ask(self, query: str, start: datetime, end: datetime) -> list[Row]:
        try:
            return ask(self.client, query, start, end)
        except BadRequestError as error:
            if "Unknown index" in str(error):  # no log has arrived yet
                return []
            raise

    def status(self) -> Row:
        return self._get(STATUS, "current") or {}

    def alerts(self, since: datetime, severity: str = "") -> list[Alert]:
        """Newest first."""
        filters: list[Row] = [{"range": {"@timestamp": {"gte": since.isoformat()}}}]
        if severity:
            filters.append({"term": {"severity": severity}})
        found = self.client.search(index=ALERTS, size=1000, sort=[{"@timestamp": "desc"}],
                                   query={"bool": {"filter": filters}})
        return [Alert.read(hit["_id"], hit["_source"]) for hit in found["hits"]["hits"]]

    def alert(self, id: str) -> Alert | None:
        doc = self._get(ALERTS, id)
        return Alert.read(id, doc) if doc else None

    def sources(self, now: datetime) -> list[Row]:
        return self._ask(SOURCES, now - timedelta(days=7), now)

    def minutes(self, addresses: list[str], start: datetime, end: datetime) -> list[Row]:
        return self._ask(MINUTES.format(condition=mentions(addresses)), start, end)

    def lines(self, alert: Alert) -> list[Row]:
        query = BEHIND.format(condition=mentions([alert.address])) + f"\n| LIMIT {LINES}"
        return self._ask(query, alert.start, alert.last)


class DemoStore:
    """The same answers from demo.json. Its times are seconds before the last full ten minutes."""
    demo = True

    def __init__(self) -> None:
        self.data = json.loads(Path(__file__).with_name("demo.json").read_text("utf-8"))

    def _time(self, ago: float) -> str:
        now = datetime.now(UTC)
        full = now.replace(minute=now.minute // 10 * 10, second=0, microsecond=0)
        return (full - timedelta(seconds=ago)).isoformat()

    def _logs(self) -> list[Row]:
        return [{"@timestamp": self._time(ago), "host_name": host, "program": program, "message": text}
                for ago, host, program, text in self.data["logs"]]

    def status(self) -> Row:
        now = datetime.now(UTC).isoformat()
        return {"@timestamp": now, "checked_until": now, "silent_sources": ["Suricata"]}

    def alerts(self, since: datetime, severity: str = "") -> list[Alert]:
        times = ("@timestamp", "first_seen", "last_seen")
        found = [Alert.read(doc["alert_id"], {**doc, **{key: self._time(doc[key]) for key in times}})
                 for doc in self.data["alerts"]]
        return [a for a in found if a.checked >= since and severity in ("", a.severity)]

    def alert(self, id: str) -> Alert | None:
        return next((a for a in self.alerts(datetime.fromtimestamp(0, UTC)) if a.id == id), None)

    def sources(self, now: datetime) -> list[Row]:
        return [{"host": host, "logs": 1000, "last_seen": (now - timedelta(seconds=ago)).isoformat()}
                for host, ago in self.data["sources"].items()]

    def minutes(self, addresses: list[str], start: datetime, end: datetime) -> list[Row]:
        hits = Counter(log["@timestamp"][:16] for log in self._logs()
                       if any(re.fullmatch(pattern(a), log["message"]) for a in addresses))
        rows = []
        for number in range(60):
            minute = start + number * MINUTE
            hit = hits[minute.isoformat()[:16]]
            normal = self.data["logs_per_minute"][minute.minute]
            rows.append({"minute": minute.isoformat(), "logs": normal + hit, "hits": hit})
        return rows

    def lines(self, alert: Alert) -> list[Row]:
        first, last = alert.start.isoformat(), alert.last.isoformat()
        return [log for log in self._logs() if first <= log["@timestamp"] <= last
                and re.fullmatch(pattern(alert.address), log["message"])][:LINES]
